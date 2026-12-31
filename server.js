const express = require('express');
const crypto = require('crypto');
const fs = require('fs');

const ADMIN_KEY = process.env.ADMIN_KEY;
if (!ADMIN_KEY) { console.error('ADMIN_KEY সেট করুন'); process.exit(1); }
const DB_FILE = process.env.DB_FILE || './db.json';

// ধাপ ১: সাময়িক ফাইল-ডেটাবেস। পরের ধাপে আসল ডেটাবেস বসবে।
let db = { users: [], sessions: {} };
if (fs.existsSync(DB_FILE)) db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
const save = () => fs.writeFileSync(DB_FILE, JSON.stringify(db));

const app = express();
app.use(express.json({ limit: '100kb' }));
const hash = (pw, salt) => crypto.scryptSync(String(pw), salt, 32).toString('hex');
const pub = u => ({ id: u.id, role: u.role, name: u.name, phone: u.phone, address: u.address, vehicle: u.vehicle, status: u.status });
const fail = (res, code, error) => res.status(code).json({ error });
const admin = (req, res, next) => req.headers['x-admin-key'] === ADMIN_KEY ? next() : fail(res, 403, 'অ্যাডমিন চাবি ভুল');

// যাত্রী সঙ্গে সঙ্গে চালু; চালক অ্যাডমিন অনুমোদনের অপেক্ষায়
app.post('/register', (req, res) => {
  const { role, name, phone, address, password, vehicle } = req.body || {};
  if (!['passenger', 'driver'].includes(role)) return fail(res, 400, 'যাত্রী বা চালক বেছে নিন');
  if (!name || !address) return fail(res, 400, 'নাম ও ঠিকানা দিন');
  if (!/^01\d{9}$/.test(phone || '')) return fail(res, 400, 'ইংরেজি অঙ্কে ১১ সংখ্যার ফোন নম্বর দিন');
  if (!password || String(password).length < 6) return fail(res, 400, 'পাসওয়ার্ড কমপক্ষে ৬ অক্ষর');
  if (role === 'driver' && !vehicle) return fail(res, 400, 'গাড়ির নম্বর দিন');
  if (db.users.some(u => u.phone === phone)) return fail(res, 409, 'এই নম্বর আগেই নিবন্ধিত');
  const salt = crypto.randomBytes(16).toString('hex');
  const user = { id: crypto.randomUUID(), role, name, phone, address, salt, passHash: hash(password, salt),
    vehicle: role === 'driver' ? vehicle : undefined, status: role === 'driver' ? 'pending' : 'active' };
  db.users.push(user); save();
  res.status(201).json(pub(user));
});

app.post('/login', (req, res) => {
  const { phone, password } = req.body || {};
  const u = db.users.find(x => x.phone === phone);
  if (!u || hash(password || '', u.salt) !== u.passHash) return fail(res, 401, 'নম্বর বা পাসওয়ার্ড ভুল');
  if (u.status === 'pending') return fail(res, 403, 'অ্যাডমিন অনুমোদনের অপেক্ষায় আছে');
  if (u.status === 'rejected') return fail(res, 403, 'নিবন্ধন বাতিল হয়েছে');
  const token = crypto.randomBytes(24).toString('hex');
  db.sessions[token] = u.id; save();
  res.json({ token, user: pub(u) });
});

app.get('/admin/pending', admin, (_, res) => res.json(db.users.filter(u => u.status === 'pending').map(pub)));
app.post('/admin/drivers/:id/:decision', admin, (req, res) => {
  const u = db.users.find(x => x.id === req.params.id && x.role === 'driver');
  const status = { approve: 'active', reject: 'rejected' }[req.params.decision];
  if (!u || !status) return fail(res, 404, 'পাওয়া যায়নি');
  u.status = status; save();
  res.json(pub(u));
});

const page = body => `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>GoLocal</title>
<style>body{font:17px sans-serif;max-width:420px;margin:auto;padding:16px}input,select,button{display:block;width:100%;box-sizing:border-box;padding:12px;margin:8px 0;font-size:16px}pre{white-space:pre-wrap}</style>${body}`;

app.get('/', (_, res) => res.send(page(`<h2>GoLocal পরীক্ষা</h2>
<select id="role"><option value="passenger">যাত্রী</option><option value="driver">চালক</option></select>
<input id="name" placeholder="নাম"><input id="address" placeholder="ঠিকানা">
<input id="phone" placeholder="ফোন নম্বর" inputmode="numeric"><input id="password" type="password" placeholder="পাসওয়ার্ড">
<input id="vehicle" placeholder="গাড়ির নম্বর (শুধু চালক)">
<button onclick="go('/register')">নিবন্ধন</button><button onclick="go('/login')">লগইন</button><pre id="out"></pre>
<script>
async function go(url){
  const body={};for(const k of ['role','name','address','phone','password','vehicle'])body[k]=document.getElementById(k).value;
  const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const d=await r.json();
  out.textContent=d.error||(url==='/login'?'লগইন সফল: '+d.user.name:'নিবন্ধন হয়েছে'+(d.status==='pending'?', অনুমোদনের অপেক্ষায়':''));
}
</script>`)));

app.get('/admin', (_, res) => res.send(page(`<h2>অ্যাডমিন</h2>
<input id="key" type="password" placeholder="অ্যাডমিন চাবি"><button onclick="load()">অপেক্ষমাণ চালক দেখুন</button><div id="list"></div>
<script>
const call=(url,method)=>fetch(url,{method,headers:{'x-admin-key':key.value}}).then(r=>r.json());
async function load(){
  const d=await call('/admin/pending');
  list.textContent=d.error||(d.length?'':'কেউ অপেক্ষায় নেই');
  if(d.error)return;
  for(const u of d){
    const p=document.createElement('p');p.textContent=u.name+' | '+u.phone+' | '+u.vehicle;list.append(p);
    for(const [a,t] of [['approve','অনুমোদন'],['reject','বাতিল']]){
      const b=document.createElement('button');b.textContent=t;
      b.onclick=async()=>{await call('/admin/drivers/'+u.id+'/'+a,'POST');load()};list.append(b);
    }
  }
}
</script>`)));

app.listen(process.env.PORT || 3000, () => console.log('GoLocal server চালু'));
