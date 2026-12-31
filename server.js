const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;
const OWNER_TOKEN = process.env.OWNER_API_TOKEN || 'sbj_9kL4mP7xQ2vR8nW5tY3zB6cF';
const DATA_FILE = path.join(__dirname, 'data.json');

app.use(cors({
  origin: process.env.ALLOWED_ORIGIN || '*',
  allowedHeaders: ['Content-Type', 'Authorization', 'x-owner-token'],
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']
}));
app.use(express.json());

// Helper: load & save local database file (data.json)
const DEFAULT_DATA = {
  products: [],
  orders: [],
  customers: [],
  subscribers: [],
  coupons: [],
  settings: { key: 'store' }
};

// With DATABASE_URL set, data is kept in Postgres. Without it, data.json is used.
const pool = process.env.DATABASE_URL
  ? new (require('pg').Pool)({ connectionString: process.env.DATABASE_URL })
  : null;
if (pool) pool.on('error', (err) => console.error('Database connection error:', err.message));

let cache = null; // copy of the database row
let saving = Promise.resolve();

function readFileDB() {
  if (!fs.existsSync(DATA_FILE)) {
    fs.writeFileSync(DATA_FILE, JSON.stringify(DEFAULT_DATA, null, 2));
    return { ...DEFAULT_DATA };
  }
  try {
    return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  } catch {
    return { ...DEFAULT_DATA };
  }
}

function readDB() {
  return pool ? structuredClone(cache) : readFileDB();
}

// Returns true once the data is safely saved
function writeDB(data) {
  if (!pool) {
    fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2));
    return Promise.resolve(true);
  }
  cache = structuredClone(data);
  const result = saving.then(() =>
    pool.query('UPDATE store SET data = $1 WHERE id = 1', [JSON.stringify(cache)])
  ).then(() => true, (err) => {
    console.error('Save failed:', err.message);
    return false;
  });
  saving = result;
  return result;
}

async function startDB() {
  if (!pool) return console.log('No DATABASE_URL: saving to data.json (temporary on Render free)');
  await pool.query('CREATE TABLE IF NOT EXISTS store (id int PRIMARY KEY, data jsonb NOT NULL)');
  await pool.query('INSERT INTO store (id, data) VALUES (1, $1) ON CONFLICT (id) DO NOTHING', [JSON.stringify(readFileDB())]);
  cache = (await pool.query('SELECT data FROM store WHERE id = 1')).rows[0].data;
  console.log('Connected to database');
}

// Helper: owner auth middleware
function requireOwner(req, res, next) {
  const tok = req.headers['x-owner-token'] || '';
  if (!OWNER_TOKEN || tok !== OWNER_TOKEN) {
    return res.status(401).json({ error: 'Unauthorized: valid owner token required' });
  }
  next();
}

// ---- SHOP PAGE (serves index.html) ----
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));

// ---- HEALTH CHECK ----
app.get('/', (req, res) => {
  res.json({ message: 'SB Handmade Jewellers backend is running!' });
});

app.get('/health', (req, res) => {
  res.json({ ok: true, service: 'sb-handmade-jewellers', mode: 'local-json' });
});

// ---- PUBLIC CUSTOMER ROUTES ----
app.get('/products', (req, res) => {
  const db = readDB();
  const sorted = [...db.products].sort((a, b) => Number(a.id) - Number(b.id));
  res.json(sorted);
});

app.post('/orders', async (req, res) => {
  const body = req.body || {};
  if (!body.id || !body.customer || !body.amount) {
    return res.status(400).json({ error: 'Missing required order fields' });
  }
  const db = readDB();
  const item = {
    id: String(body.id),
    customer: String(body.customer),
    email: String(body.email || ''),
    phone: String(body.phone || ''),
    address: String(body.address || ''),
    items: Array.isArray(body.items) ? body.items : [],
    amount: Number(body.amount),
    pay: String(body.pay || 'Cash on delivery'),
    utr: String(body.utr || ''),
    status: 'Processing',
    date: String(body.date || new Date().toLocaleDateString('en-IN')),
    ts: Number(body.ts || Date.now())
  };
  // Customers can only add orders, never replace one (that would reset its status)
  const baseId = item.id;
  for (let n = 2; db.orders.some((o) => o.id === item.id); n++) item.id = `${baseId}-${n}`;
  db.orders.push(item);
  if (!(await writeDB(db))) return res.status(503).json({ error: 'Could not save. Please try again.' });
  res.status(201).json({ ok: true, order: item });
});

app.post('/customers', async (req, res) => {
  const body = req.body || {};
  if (!body.email) return res.status(400).json({ error: 'Email required' });
  const db = readDB();
  const item = {
    email: String(body.email).toLowerCase(),
    name: String(body.name || ''),
    phone: String(body.phone || ''),
    joined: String(body.joined || new Date().toLocaleDateString('en-IN'))
  };
  const idx = db.customers.findIndex((c) => c.email === item.email);
  if (idx >= 0) db.customers[idx] = item;
  else db.customers.push(item);
  if (!(await writeDB(db))) return res.status(503).json({ error: 'Could not save. Please try again.' });
  res.status(201).json({ ok: true, customer: item });
});

app.post('/subscribers', async (req, res) => {
  const body = req.body || {};
  if (!body.email) return res.status(400).json({ error: 'Email required' });
  const db = readDB();
  const email = String(body.email).toLowerCase();
  const item = { email, date: new Date().toLocaleDateString('en-IN') };
  const idx = db.subscribers.findIndex((s) => s.email === email);
  if (idx >= 0) db.subscribers[idx] = item;
  else db.subscribers.push(item);
  if (!(await writeDB(db))) return res.status(503).json({ error: 'Could not save. Please try again.' });
  res.status(201).json({ ok: true });
});

// ---- CUSTOMER EMAIL SIGN-IN ----
// Letters and numbers only, at least one of each, 8 or more characters
const PASSWORD_RULE = /^(?=.*[A-Za-z])(?=.*\d)[A-Za-z\d]{8,64}$/;
const hashPassword = (password, salt) => crypto.scryptSync(password, salt, 64).toString('hex');

// Block an email + address for 15 minutes after 5 wrong passwords
const failedLogins = new Map();

app.post('/auth/signup', async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const name = String(req.body?.name || '').trim() || email.split('@')[0];
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
    return res.status(400).json({ error: 'Enter a valid email address.' });
  }
  if (!PASSWORD_RULE.test(password)) {
    return res.status(400).json({ error: 'Password needs 8 or more letters and numbers, with at least one of each.' });
  }
  const db = readDB();
  const users = db.users || [];
  if (users.some((u) => u.email === email)) {
    return res.status(409).json({ error: 'This email already has an account. Please sign in.' });
  }
  const salt = crypto.randomBytes(16).toString('hex');
  db.users = [...users, { email, name, salt, hash: hashPassword(password, salt) }];
  if (!(await writeDB(db))) return res.status(503).json({ error: 'Could not save. Please try again.' });
  res.status(201).json({ ok: true, user: { email, name } });
});

app.post('/auth/login', (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '').slice(0, 64);
  const key = `${req.ip}|${email}`;
  const fail = failedLogins.get(key);
  if (fail && fail.count >= 5 && Date.now() - fail.at < 15 * 60 * 1000) {
    return res.status(429).json({ error: 'Too many attempts. Try again in 15 minutes.' });
  }
  const user = (readDB().users || []).find((u) => u.email === email);
  const ok = user && crypto.timingSafeEqual(
    Buffer.from(user.hash, 'hex'),
    Buffer.from(hashPassword(password, user.salt), 'hex')
  );
  if (!ok) {
    const count = fail && Date.now() - fail.at < 15 * 60 * 1000 ? fail.count + 1 : 1;
    failedLogins.set(key, { count, at: Date.now() });
    return res.status(401).json({ error: 'Incorrect email or password.' });
  }
  failedLogins.delete(key);
  res.json({ ok: true, user: { email: user.email, name: user.name } });
});

// ---- OWNER-ONLY ROUTES (x-owner-token required) ----
app.get('/admin/orders', requireOwner, (req, res) => {
  const db = readDB();
  const sorted = [...db.orders].sort((a, b) => Number(b.ts || 0) - Number(a.ts || 0));
  res.json(sorted);
});

app.patch('/admin/orders/:id', requireOwner, async (req, res) => {
  const id = decodeURIComponent(req.params.id);
  const status = String(req.body?.status || 'Processing');
  const db = readDB();
  const order = db.orders.find((o) => o.id === id);
  if (!order) return res.status(404).json({ error: 'Order not found' });
  order.status = status;
  if (!(await writeDB(db))) return res.status(503).json({ error: 'Could not save. Please try again.' });
  res.json({ ok: true, id, status });
});

app.get('/admin/customers', requireOwner, (req, res) => {
  const db = readDB();
  res.json(db.customers);
});

app.get('/admin/subscribers', requireOwner, (req, res) => {
  const db = readDB();
  res.json(db.subscribers);
});

app.post('/admin/products', requireOwner, async (req, res) => {
  const body = req.body || {};
  const db = readDB();
  const item = {
    ...body,
    id: Number(body.id || Date.now()),
    price: Number(body.price || 0),
    stock: Number(body.stock || 0),
    sold: Number(body.sold || 0)
  };
  const idx = db.products.findIndex((p) => Number(p.id) === item.id);
  if (idx >= 0) db.products[idx] = item;
  else db.products.push(item);
  if (!(await writeDB(db))) return res.status(503).json({ error: 'Could not save. Please try again.' });
  res.status(201).json({ ok: true, product: item });
});

app.delete('/admin/products/:id', requireOwner, async (req, res) => {
  const id = Number(req.params.id);
  const db = readDB();
  db.products = db.products.filter((p) => Number(p.id) !== id);
  if (!(await writeDB(db))) return res.status(503).json({ error: 'Could not save. Please try again.' });
  res.json({ ok: true, id });
});

app.put('/admin/settings', requireOwner, async (req, res) => {
  const db = readDB();
  db.settings = { key: 'store', ...(req.body || {}) };
  if (!(await writeDB(db))) return res.status(503).json({ error: 'Could not save. Please try again.' });
  res.json({ ok: true });
});

app.get('/admin/coupons', requireOwner, (req, res) => {
  const db = readDB();
  res.json(db.coupons);
});

// 404 fallback
app.use((req, res) => {
  res.status(404).json({ error: 'Route not found' });
});

startDB().then(() => {
  app.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`);
  });
}).catch((err) => {
  console.error('Could not connect to the database:', err.message);
  process.exit(1);
});