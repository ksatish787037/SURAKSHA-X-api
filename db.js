/**
 * SURAKSHA-X Dual-Mode Database Layer
 * - If DATABASE_URL is set -> uses PostgreSQL (Supabase / Neon / Render / Railway).
 * - Otherwise -> uses an atomic local JSON file DB (data/suraksha-db.json)
 *   so complaint registration works out-of-the-box with zero native build tools.
 */

const fs = require('fs');
const path = require('path');

const DATA_DIR = path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'suraksha-db.json');

let mode = 'local-file';
let pool = null;

/* ---------------- Helpers ---------------- */
function ensureLocalDb() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(DB_FILE)) {
    const initial = { complaints: [], transactions: [] };
    fs.writeFileSync(DB_FILE, JSON.stringify(initial, null, 2), 'utf8');
  }
}

function readLocalDb() {
  ensureLocalDb();
  try {
    const raw = fs.readFileSync(DB_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    return {
      complaints: Array.isArray(parsed.complaints) ? parsed.complaints : [],
      transactions: Array.isArray(parsed.transactions) ? parsed.transactions : []
    };
  } catch {
    return { complaints: [], transactions: [] };
  }
}

function writeLocalDb(data) {
  ensureLocalDb();
  const tmpFile = `${DB_FILE}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmpFile, DB_FILE);
}

function nextId(prefix, rows, pad = 4) {
  const year = new Date().getFullYear();
  const base = prefix === 'CMP' ? `CMP-${year}-` : 'TXN-';
  let max = prefix === 'CMP' ? 0 : 1000;
  for (const r of rows) {
    const m = String(r.id || '').match(/(\d+)$/);
    if (m) {
      const n = parseInt(m[1], 10);
      if (!Number.isNaN(n) && n > max) max = n;
    }
  }
  return prefix === 'CMP'
    ? `${base}${String(max + 1).padStart(pad, '0')}`
    : `${base}${max + 1}`;
}

function mapComplaintRow(r) {
  return {
    id: r.id,
    createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : r.created_at,
    updatedAt: r.updated_at instanceof Date ? r.updated_at.toISOString() : r.updated_at,
    txnId: r.txn_id || '',
    type: r.type,
    priority: r.priority,
    status: r.status,
    victimName: r.victim_name || '',
    victimContact: r.victim_contact || '',
    utr: r.utr || '',
    vpa: r.vpa || '',
    amount: r.amount === null || r.amount === undefined ? null : Number(r.amount),
    category: r.category || 'Suspicious',
    bank: r.bank || '',
    summary: r.summary || ''
  };
}

function mapTxnRow(r) {
  return {
    id: r.id,
    createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : r.created_at,
    inputType: r.input_type || 'message',
    rawInput: r.raw_input || '',
    utr: r.utr || '',
    utrFormat: r.utr_format || '',
    vpa: r.vpa || '',
    payeeName: r.payee_name || '',
    amount: r.amount === null || r.amount === undefined ? null : Number(r.amount),
    direction: r.direction || 'Unknown',
    bank: r.bank || '',
    phones: Array.isArray(r.phones) ? r.phones : [],
    urls: Array.isArray(r.urls) ? r.urls : [],
    note: r.note || '',
    category: r.category || 'Pending Verification',
    riskScore: Number(r.risk_score) || 0,
    riskLevel: r.risk_level || 'low',
    status: r.status || 'Pending',
    signals: Array.isArray(r.signals) ? r.signals : [],
    aiSummary: r.ai_summary || ''
  };
}

/* ---------------- Init ---------------- */
async function init() {
  if (process.env.DATABASE_URL) {
    const { Pool } = require('pg');
    const useSsl = !/localhost|127\.0\.0\.1/i.test(process.env.DATABASE_URL);
    pool = new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: useSsl ? { rejectUnauthorized: false } : false
    });

    await pool.query(`
      CREATE TABLE IF NOT EXISTS complaints (
        id TEXT PRIMARY KEY,
        txn_id TEXT DEFAULT '',
        type TEXT NOT NULL,
        priority TEXT NOT NULL DEFAULT 'Medium',
        status TEXT NOT NULL DEFAULT 'Open',
        victim_name TEXT DEFAULT '',
        victim_contact TEXT DEFAULT '',
        utr TEXT DEFAULT '',
        vpa TEXT DEFAULT '',
        amount NUMERIC(14,2),
        category TEXT NOT NULL DEFAULT 'Suspicious',
        bank TEXT DEFAULT '',
        summary TEXT DEFAULT '',
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS transactions (
        id TEXT PRIMARY KEY,
        input_type TEXT NOT NULL DEFAULT 'message',
        raw_input TEXT DEFAULT '',
        utr TEXT DEFAULT '',
        utr_format TEXT DEFAULT '',
        vpa TEXT DEFAULT '',
        payee_name TEXT DEFAULT '',
        amount NUMERIC(14,2),
        direction TEXT DEFAULT 'Unknown',
        bank TEXT DEFAULT '',
        phones JSONB NOT NULL DEFAULT '[]'::jsonb,
        urls JSONB NOT NULL DEFAULT '[]'::jsonb,
        note TEXT DEFAULT '',
        category TEXT NOT NULL DEFAULT 'Pending Verification',
        risk_score INTEGER NOT NULL DEFAULT 0,
        risk_level TEXT NOT NULL DEFAULT 'low',
        status TEXT NOT NULL DEFAULT 'Pending',
        signals JSONB NOT NULL DEFAULT '[]'::jsonb,
        ai_summary TEXT DEFAULT '',
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);

    mode = 'postgres';
    console.log('SURAKSHA-X DB initialized: PostgreSQL');
  } else {
    ensureLocalDb();
    mode = 'local-file';
    console.log(`SURAKSHA-X DB initialized: local JSON file (${DB_FILE})`);
  }
}

function getType() {
  return mode;
}

/* ---------------- Complaints CRUD ---------------- */
async function listComplaints(filters = {}) {
  const { status, type, q } = filters;
  if (mode === 'postgres') {
    const clauses = [];
    const params = [];
    if (status && status !== 'all') {
      params.push(status);
      clauses.push(`status = $${params.length}`);
    }
    if (type && type !== 'all') {
      params.push(type);
      clauses.push(`type = $${params.length}`);
    }
    if (q) {
      params.push(`%${String(q).trim()}%`);
      const p = `$${params.length}`;
      clauses.push(`(id ILIKE ${p} OR utr ILIKE ${p} OR vpa ILIKE ${p} OR victim_name ILIKE ${p} OR category ILIKE ${p} OR summary ILIKE ${p})`);
    }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const res = await pool.query(`SELECT * FROM complaints ${where} ORDER BY created_at DESC LIMIT 500`, params);
    return res.rows.map(mapComplaintRow);
  }

  const db = readLocalDb();
  let list = db.complaints.slice();
  if (status && status !== 'all') list = list.filter((c) => c.status === status);
  if (type && type !== 'all') list = list.filter((c) => c.type === type);
  if (q) {
    const needle = String(q).trim().toLowerCase();
    list = list.filter((c) =>
      `${c.id} ${c.utr} ${c.vpa} ${c.victimName} ${c.category} ${c.summary}`.toLowerCase().includes(needle)
    );
  }
  return list.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt)).slice(0, 500);
}

async function createComplaint(payload) {
  const now = new Date().toISOString();
  if (mode === 'postgres') {
    const existing = await pool.query('SELECT id FROM complaints');
    const id = nextId('CMP', existing.rows, 4);
    const res = await pool.query(
      `INSERT INTO complaints
        (id, txn_id, type, priority, status, victim_name, victim_contact, utr, vpa, amount, category, bank, summary, created_at, updated_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$14)
       RETURNING *`,
      [
        id, payload.txnId, payload.type, payload.priority, 'Open',
        payload.victimName, payload.victimContact, payload.utr, payload.vpa,
        payload.amount, payload.category, payload.bank, payload.summary, now
      ]
    );
    // Mark linked transaction Reported if present
    if (payload.txnId) {
      await pool.query(`UPDATE transactions SET status = 'Reported' WHERE id = $1`, [payload.txnId]);
    }
    return mapComplaintRow(res.rows[0]);
  }

  const db = readLocalDb();
  const id = nextId('CMP', db.complaints, 4);
  const record = {
    id,
    createdAt: now,
    updatedAt: now,
    txnId: payload.txnId,
    type: payload.type,
    priority: payload.priority,
    status: 'Open',
    victimName: payload.victimName,
    victimContact: payload.victimContact,
    utr: payload.utr,
    vpa: payload.vpa,
    amount: payload.amount,
    category: payload.category,
    bank: payload.bank,
    summary: payload.summary
  };
  db.complaints.unshift(record);
  if (payload.txnId) {
    const txn = db.transactions.find((t) => t.id === payload.txnId);
    if (txn) txn.status = 'Reported';
  }
  writeLocalDb(db);
  return record;
}

async function updateComplaint(id, patch) {
  const now = new Date().toISOString();
  if (mode === 'postgres') {
    const fields = [];
    const params = [];
    if (patch.status) {
      params.push(patch.status);
      fields.push(`status = $${params.length}`);
    }
    if (patch.priority) {
      params.push(patch.priority);
      fields.push(`priority = $${params.length}`);
    }
    if (!fields.length) return null;
    params.push(now);
    fields.push(`updated_at = $${params.length}`);
    params.push(id);
    const res = await pool.query(
      `UPDATE complaints SET ${fields.join(', ')} WHERE id = $${params.length} RETURNING *`,
      params
    );
    return res.rows[0] ? mapComplaintRow(res.rows[0]) : null;
  }

  const db = readLocalDb();
  const idx = db.complaints.findIndex((c) => c.id === id);
  if (idx === -1) return null;
  if (patch.status) db.complaints[idx].status = patch.status;
  if (patch.priority) db.complaints[idx].priority = patch.priority;
  db.complaints[idx].updatedAt = now;
  writeLocalDb(db);
  return db.complaints[idx];
}

async function deleteComplaint(id) {
  if (mode === 'postgres') {
    const res = await pool.query('DELETE FROM complaints WHERE id = $1 RETURNING id', [id]);
    return res.rowCount > 0;
  }
  const db = readLocalDb();
  const before = db.complaints.length;
  db.complaints = db.complaints.filter((c) => c.id !== id);
  if (db.complaints.length === before) return false;
  writeLocalDb(db);
  return true;
}

/* ---------------- Transactions CRUD ---------------- */
async function listTransactions() {
  if (mode === 'postgres') {
    const res = await pool.query('SELECT * FROM transactions ORDER BY created_at DESC LIMIT 500');
    return res.rows.map(mapTxnRow);
  }
  const db = readLocalDb();
  return db.transactions.slice().sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt)).slice(0, 500);
}

async function createTransaction(payload) {
  const now = new Date().toISOString();
  if (mode === 'postgres') {
    const existing = await pool.query('SELECT id FROM transactions');
    const id = nextId('TXN', existing.rows);
    const res = await pool.query(
      `INSERT INTO transactions
        (id, input_type, raw_input, utr, utr_format, vpa, payee_name, amount, direction, bank, phones, urls, note, category, risk_score, risk_level, status, signals, ai_summary, created_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12::jsonb,$13,$14,$15,$16,$17,$18::jsonb,$19,$20)
       RETURNING *`,
      [
        id, payload.inputType, payload.rawInput, payload.utr, payload.utrFormat,
        payload.vpa, payload.payeeName, payload.amount, payload.direction, payload.bank,
        JSON.stringify(payload.phones || []), JSON.stringify(payload.urls || []),
        payload.note, payload.category, payload.riskScore, payload.riskLevel, payload.status,
        JSON.stringify(payload.signals || []), payload.aiSummary || '', now
      ]
    );
    return mapTxnRow(res.rows[0]);
  }

  const db = readLocalDb();
  const id = nextId('TXN', db.transactions);
  const record = { ...payload, id, createdAt: now };
  db.transactions.unshift(record);
  writeLocalDb(db);
  return record;
}

async function updateTransaction(id, patch) {
  if (mode === 'postgres') {
    const fields = [];
    const params = [];
    if (patch.status) {
      params.push(patch.status);
      fields.push(`status = $${params.length}`);
    }
    if (patch.category) {
      params.push(patch.category);
      fields.push(`category = $${params.length}`);
    }
    if (!fields.length) return null;
    params.push(id);
    const res = await pool.query(
      `UPDATE transactions SET ${fields.join(', ')} WHERE id = $${params.length} RETURNING *`,
      params
    );
    return res.rows[0] ? mapTxnRow(res.rows[0]) : null;
  }

  const db = readLocalDb();
  const idx = db.transactions.findIndex((t) => t.id === id);
  if (idx === -1) return null;
  if (patch.status) db.transactions[idx].status = patch.status;
  if (patch.category) db.transactions[idx].category = patch.category;
  writeLocalDb(db);
  return db.transactions[idx];
}

async function deleteTransaction(id) {
  if (mode === 'postgres') {
    const res = await pool.query('DELETE FROM transactions WHERE id = $1 RETURNING id', [id]);
    return res.rowCount > 0;
  }
  const db = readLocalDb();
  const before = db.transactions.length;
  db.transactions = db.transactions.filter((t) => t.id !== id);
  if (db.transactions.length === before) return false;
  writeLocalDb(db);
  return true;
}

module.exports = {
  init,
  getType,
  listComplaints,
  createComplaint,
  updateComplaint,
  deleteComplaint,
  listTransactions,
  createTransaction,
  updateTransaction,
  deleteTransaction
};
