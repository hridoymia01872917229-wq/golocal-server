const express = require('express');
const multer = require('multer');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
app.use(express.json());

const ADMIN_KEY = process.env.ADMIN_KEY;
if (!ADMIN_KEY) { console.error('Set ADMIN_KEY'); process.exit(1); }

const UP = path.join(__dirname, 'uploads');
fs.mkdirSync(UP, { recursive: true });
app.use('/uploads', express.static(UP));

const upload = multer({
  storage: multer.diskStorage({
    destination: UP,
    filename: (req, file, cb) =>
      cb(null, Date.now() + '-' + Math.round(Math.random() * 1e6) + path.extname(file.originalname))
  }),
  limits: { fileSize: 5 * 1024 * 1024 }
});

const users = [];
const sessions = {};

const hash = (p) => crypto.createHash('sha256').update(p).digest('hex');
const safe = (u) => ({ id: u.id, role: u.role, name: u.name, address: u.address, phone: u.phone, carNumber: u.carNumber, photo: u.photo, carPhotos: u.carPhotos, status: u.status });

app.get('/', (req, res) => res.send('GoLocal server is running'));

app.post('/register', upload.fields([{ name: 'photo', maxCount: 1 }, { name: 'carPhotos', maxCount: 4 }]), (req, res) => {
  const { role, name, address, phone, password, carNumber } = req.body;
  if (!['passenger', 'driver'].includes(role)) return res.status(400).json({ error: 'role must be passenger or driver' });
  if (!name || !phone || !password) return res.status(400).json({ error: 'name, phone, password required' });
  if (users.find((u) => u.phone === phone)) return res.status(400).json({ error: 'phone already registered' });
  const f = req.files || {};
  const user = {
    id: crypto.randomUUID(), role, name, address, phone,
    passwordHash: hash(password),
    carNumber: role === 'driver' ? carNumber : undefined,
    photo: f.photo ? '/uploads/' + f.photo[0].filename : undefined,
    carPhotos: (f.carPhotos || []).map((x) => '/uploads/' + x.filename),
    status: role === 'driver' ? 'pending' : 'active'
  };
  users.push(user);
  res.json({ message: 'registered', user: safe(user) });
});

app.post('/login', (req, res) => {
  const { phone, password } = req.body;
  const u = users.find((x) => x.phone === phone && x.passwordHash === hash(password));
  if (!u) return res.status(401).json({ error: 'wrong phone or password' });
  if (u.status !== 'active') return res.status(403).json({ error: 'account not active: ' + u.status });
  const token = crypto.randomUUID();
  sessions[token] = u.id;
  res.json({ token, user: safe(u) });
});

const admin = (req, res, next) => {
  if (req.headers['x-admin-key'] !== ADMIN_KEY) return res.status(401).json({ error: 'bad admin key' });
  next();
};

app.get('/admin/drivers', admin, (req, res) => {
  res.json(users.filter((u) => u.role === 'driver').map(safe));
});

app.post('/admin/drivers/:id/approve', admin, (req, res) => {
  const u = users.find((x) => x.id === req.params.id && x.role === 'driver');
  if (!u) return res.status(404).json({ error: 'driver not found' });
  u.status = 'active';
  res.json({ message: 'approved', user: safe(u) });
});

app.post('/admin/drivers/:id/reject', admin, (req, res) => {
  const u = users.find((x) => x.id === req.params.id && x.role === 'driver');
  if (!u) return res.status(404).json({ error: 'driver not found' });
  u.status = 'rejected';
  res.json({ message: 'rejected', user: safe(u) });
});

app.listen(process.env.PORT || 3000, () => console.log('GoLocal server up'));
