-- SURAKSHA-X PostgreSQL Schema (Compatible with Supabase, Neon, Render, Railway)
-- Note: server.js also runs CREATE TABLE IF NOT EXISTS automatically on startup.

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

CREATE INDEX IF NOT EXISTS idx_complaints_status ON complaints (status);
CREATE INDEX IF NOT EXISTS idx_complaints_utr ON complaints (utr);
CREATE INDEX IF NOT EXISTS idx_complaints_created_at ON complaints (created_at DESC);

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

CREATE INDEX IF NOT EXISTS idx_transactions_utr ON transactions (utr);
CREATE INDEX IF NOT EXISTS idx_transactions_created_at ON transactions (created_at DESC);
