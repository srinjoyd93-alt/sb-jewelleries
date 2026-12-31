const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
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

function readDB() {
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

function writeDB(data) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2));
}

// Helper: owner auth middleware
function requireOwner(req, res, next) {
  const tok = req.headers['x-owner-token'] || '';
  if (!OWNER_TOKEN || tok !== OWNER_TOKEN) {
    return res.status(401).json({ error: 'Unauthorized: valid owner token required' });
  }
  next();
}

// ---- HEALTH CHECK ----
app.use(express.static(__dirname));

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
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
    email: String(body.email).toLowerCase(),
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
  const email = String(body.email).toLowerCase();
  const item = { email, date: new Date().toLocaleDateString('en-IN') };
  const idx = db.subscribers.findIndex((s) => s.email === email);
  if (idx >= 0) db.subscribers[idx] = item;
  else db.subscribers.push(item);
  writeDB(db);
  res.status(201).json({ ok: true });
});

// ---- OWNER-ONLY ROUTES (x-owner-token required) ----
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
