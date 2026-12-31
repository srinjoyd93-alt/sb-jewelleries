const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const bcrypt = require('bcrypt');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;
const OWNER_TOKEN = process.env.OWNER_API_TOKEN || 'sbj_9kL4mP7xQ2vR8nW5tY3zB6cF';
const DATA_FILE = path.join(__dirname, 'data.json');

// CHANGED: Exact 10-character alphanumeric password rule
const PASSWORD_10_ALPHANUM = /^[A-Za-z0-9]{10}$/;
const BCRYPT_ROUNDS = 12;
const SESSION_COOKIE = 'sb_session';
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 7;

app.use(cors({
  origin: process.env.ALLOWED_ORIGIN || '*',
  credentials: true, // CHANGED: required for browser session cookies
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
  users: [],      // CHANGED: { email, passwordHash, role, createdAt }
  sessions: [],   // CHANGED: { token, email, role, expiresAt }
  settings: { key: 'store' }
};

function readDB() {
  if (!fs.existsSync(DATA_FILE)) {
    const initial = structuredClone(DEFAULT_DATA);
    fs.writeFileSync(DATA_FILE, JSON.stringify(initial, null, 2));
    return initial;
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    return {
      ...structuredClone(DEFAULT_DATA),
      ...parsed,
      users: Array.isArray(parsed.users) ? parsed.users : [],
      sessions: Array.isArray(parsed.sessions) ? parsed.sessions : []
    };
  } catch {
    return structuredClone(DEFAULT_DATA);
  }
}

function writeDB(data) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2));
}

function normalizeEmail(email = '') {
  return String(email).trim().toLowerCase();
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  return header.split(';').reduce((acc, part) => {
    const idx = part.indexOf('=');
    if (idx > 0) {
      acc[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    }
    return acc;
  }, {});
}

function getSessionUser(req, db) {
  const token = parseCookies(req)[SESSION_COOKIE];
  if (!token) return null;
  const now = Date.now();
  const active = db.sessions.filter((s) => Number(s.expiresAt || 0) > now);
  if (active.length !== db.sessions.length) {
    db.sessions = active;
    writeDB(db);
  }
  return active.find((s) => s.token === token) || null;
}

function setSessionCookie(res, token) {
  const isProd = process.env.NODE_ENV === 'production' || Boolean(process.env.RENDER);
  res.cookie(SESSION_COOKIE, token, {
    httpOnly: true,
    secure: isProd,
    sameSite: isProd ? 'none' : 'lax',
    maxAge: SESSION_TTL_MS,
    path: '/'
  });
}

// Helper: owner auth middleware (supports session cookie OR legacy x-owner-token)
function requireOwner(req, res, next) {
  const tok = req.headers['x-owner-token'] || '';
  if (OWNER_TOKEN && tok === OWNER_TOKEN) {
    return next();
  }
  const db = readDB();
  const session = getSessionUser(req, db);
  if (session && session.role === 'owner') {
    req.user = session;
    return next();
  }
  return res.status(401).json({ error: 'Unauthorized: valid owner session or token required' });
}

// ---- AUTH ROUTES (10-CHAR ALPHANUMERIC PASSWORD) ----
app.post('/api/auth/register', async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const password = String(req.body?.password || '');

  if (!email || !PASSWORD_10_ALPHANUM.test(password)) {
    return res.status(400).json({
      error: 'Email is required and password must be exactly 10 alphanumeric characters (A-Z, a-z, 0-9).'
    });
  }

  const db = readDB();
  if (db.users.some((u) => u.email === email)) {
    return res.status(409).json({ error: 'Account already exists for this email.' });
  }

  const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
  const role = db.users.length === 0 ? 'owner' : 'customer';
  const user = { email, passwordHash, role, createdAt: new Date().toISOString() };
  db.users.push(user);

  const token = crypto.randomBytes(32).toString('hex');
  db.sessions.push({ token, email, role, expiresAt: Date.now() + SESSION_TTL_MS });
  writeDB(db);

  setSessionCookie(res, token);
  return res.status(201).json({ ok: true, email, role });
});

app.post('/api/auth/login', async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const password = String(req.body?.password || '');

  if (!email || !PASSWORD_10_ALPHANUM.test(password)) {
    return res.status(400).json({
      error: 'Email is required and password must be exactly 10 alphanumeric characters (A-Z, a-z, 0-9).'
    });
  }

  const db = readDB();
  const user = db.users.find((u) => u.email === email);
  if (!user || !user.passwordHash) {
    return res.status(401).json({ error: 'Invalid email or password.' });
  }

  const ok = await bcrypt.compare(password, user.passwordHash);
  if (!ok) {
    return res.status(401).json({ error: 'Invalid email or password.' });
  }

  const token = crypto.randomBytes(32).toString('hex');
  db.sessions.push({ token, email: user.email, role: user.role, expiresAt: Date.now() + SESSION_TTL_MS });
  writeDB(db);

  setSessionCookie(res, token);
  return res.json({ ok: true, email: user.email, role: user.role });
});

app.post('/api/auth/set-password', async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const password = String(req.body?.password || '');

  if (!email || !PASSWORD_10_ALPHANUM.test(password)) {
    return res.status(400).json({
      error: 'Password must be exactly 10 alphanumeric characters (A-Z, a-z, 0-9).'
    });
  }

  const db = readDB();
  const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
  const idx = db.users.findIndex((u) => u.email === email);
  if (idx >= 0) {
    db.users[idx].passwordHash = passwordHash;
  } else {
    db.users.push({ email, passwordHash, role: 'customer', createdAt: new Date().toISOString() });
  }
  writeDB(db);
  return res.json({ ok: true, message: '10-character alphanumeric password saved.' });
});

app.post('/api/auth/logout', (req, res) => {
  const token = parseCookies(req)[SESSION_COOKIE];
  if (token) {
    const db = readDB();
    db.sessions = db.sessions.filter((s) => s.token !== token);
    writeDB(db);
  }
  res.clearCookie(SESSION_COOKIE, { path: '/' });
  return res.json({ ok: true });
});

app.get('/api/auth/me', (req, res) => {
  const db = readDB();
  const session = getSessionUser(req, db);
  if (!session) return res.status(401).json({ authenticated: false });
  return res.json({ authenticated: true, email: session.email, role: session.role });
});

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

app.post('/orders', (req, res) => {
  const body = req.body || {};
  if (!body.id || !body.customer || !body.amount) {
    return res.status(400).json({ error: 'Missing required order fields' });
  }
  const db = readDB();
  const item = {
    id: String(body.id),
    customer: String(body.customer),
    email: normalizeEmail(body.email || ''),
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
  const existingIdx = db.orders.findIndex((o) => o.id === item.id);
  if (existingIdx >= 0) db.orders[existingIdx] = item;
  else db.orders.push(item);
  writeDB(db);
  res.status(201).json({ ok: true, order: item });
});

app.post('/customers', (req, res) => {
  const body = req.body || {};
  if (!body.email) return res.status(400).json({ error: 'Email required' });
  const db = readDB();
  const item = {
    email: normalizeEmail(body.email),
    name: String(body.name || ''),
    phone: String(body.phone || ''),
    joined: String(body.joined || new Date().toLocaleDateString('en-IN'))
  };
  const idx = db.customers.findIndex((c) => c.email === item.email);
  if (idx >= 0) db.customers[idx] = item;
  else db.customers.push(item);
  writeDB(db);
  res.status(201).json({ ok: true, customer: item });
});

app.post('/subscribers', (req, res) => {
  const body = req.body || {};
  if (!body.email) return res.status(400).json({ error: 'Email required' });
  const db = readDB();
  const email = normalizeEmail(body.email);
  const item = { email, date: new Date().toLocaleDateString('en-IN') };
  const idx = db.subscribers.findIndex((s) => s.email === email);
  if (idx >= 0) db.subscribers[idx] = item;
  else db.subscribers.push(item);
  writeDB(db);
  res.status(201).json({ ok: true });
});

// ---- OWNER-ONLY ROUTES ----
app.get('/admin/orders', requireOwner, (req, res) => {
  const db = readDB();
  const sorted = [...db.orders].sort((a, b) => Number(b.ts || 0) - Number(a.ts || 0));
  res.json(sorted);
});

app.patch('/admin/orders/:id', requireOwner, (req, res) => {
  const id = decodeURIComponent(req.params.id);
  const status = String(req.body?.status || 'Processing');
  const db = readDB();
  const order = db.orders.find((o) => o.id === id);
  if (!order) return res.status(404).json({ error: 'Order not found' });
  order.status = status;
  writeDB(db);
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

app.post('/admin/products', requireOwner, (req, res) => {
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
  writeDB(db);
  res.status(201).json({ ok: true, product: item });
});

app.delete('/admin/products/:id', requireOwner, (req, res) => {
  const id = Number(req.params.id);
  const db = readDB();
  db.products = db.products.filter((p) => Number(p.id) !== id);
  writeDB(db);
  res.json({ ok: true, id });
});

app.put('/admin/settings', requireOwner, (req, res) => {
  const db = readDB();
  db.settings = { key: 'store', ...(req.body || {}) };
  writeDB(db);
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

app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});