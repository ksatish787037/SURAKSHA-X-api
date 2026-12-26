/**
 * SURAKSHA-X Backend API & Persistent Database Server
 *
 * Features:
 *  - Persistent complaints & transactions DB via db.js
 *    (PostgreSQL when DATABASE_URL is set; automatic data/suraksha-db.json otherwise)
 *  - Keeps Gemini, Safe Browsing, URLhaus, and VirusTotal API keys safely on the server
 *  - Optional ADMIN_TOKEN protects GET/PATCH/DELETE on complaints when deployed publicly
 *    (POST /api/complaints stays open so anyone can register a complaint!)
 *
 * Setup:
 *   npm install
 *   copy .env.example .env
 *   npm start
 */

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const db = require('./db');

const app = express();
const PORT = Number(process.env.PORT) || 8787;

// Respect reverse-proxy headers (Render/Railway) so req.ip rate-limiting is per visitor
app.set('trust proxy', 1);

const ALLOWED_COMPLAINT_TYPES = new Set([
  'Cyber Crime (1930)',
  'Bank Grievance',
  'NPCI UPI Dispute',
  'Scam Report'
]);
const ALLOWED_PRIORITIES = new Set(['Critical', 'High', 'Medium', 'Low']);
const ALLOWED_COMPLAINT_STATUSES = new Set(['Open', 'Under Review', 'Submitted', 'Resolved']);
const ALLOWED_TXN_STATUSES = new Set(['Flagged', 'Pending', 'Reviewed', 'Reported', 'Safe']);

app.use(cors({ origin: process.env.ALLOWED_ORIGIN || '*' }));
app.use(express.json({ limit: '1mb' }));

// Simple in-memory rate limiter (60 requests / minute per IP)
const hits = new Map();
app.use((req, res, next) => {
  if (req.path === '/api/health') return next();
  const ip = req.ip || 'local';
  const now = Date.now();
  const recent = (hits.get(ip) || []).filter((t) => now - t < 60_000);
  if (recent.length >= 60) {
    return res.status(429).json({ error: 'Rate limit exceeded. Try again in a minute.' });
  }
  recent.push(now);
  hits.set(ip, recent);
  next();
});

function cleanStr(val, maxLen = 500) {
  return String(val ?? '').trim().slice(0, maxLen);
}

function cleanAmount(val) {
  if (val === null || val === undefined || val === '') return null;
  const n = Number(val);
  if (!Number.isFinite(n) || n < 0 || n > 1e11) return null;
  return Math.round(n * 100) / 100;
}

// Optional admin guard for sensitive read/update/delete routes
function requireAdmin(req, res, next) {
  const expected = String(process.env.ADMIN_TOKEN || '').trim();
  if (!expected) return next();
  const authHeader = String(req.headers.authorization || '');
  const bearer = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
  const provided = String(req.headers['x-admin-token'] || bearer || '').trim();
  if (!provided || provided !== expected) {
    return res.status(401).json({ error: 'Admin token required for this action.' });
  }
  next();
}

/* ---------------- Root ---------------- */
app.get('/', (_req, res) => {
  res.json({
    ok: true,
    service: 'SURAKSHA-X API',
    dbType: db.getType(),
    health: '/api/health',
    endpoints: [
      'GET /api/health',
      'POST /api/complaints',
      'GET/PATCH/DELETE /api/complaints (admin)',
      'GET/POST/PATCH/DELETE /api/transactions (admin)',
      'POST /api/ai-analyze',
      'POST /api/threat-check'
    ]
  });
});

/* ---------------- Health ---------------- */
app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    dbType: db.getType(),
    adminProtected: Boolean(String(process.env.ADMIN_TOKEN || '').trim()),
    hasGeminiKey: Boolean(process.env.GEMINI_API_KEY),
    hasSafeBrowsingKey: Boolean(process.env.SAFE_BROWSING_API_KEY),
    hasUrlhausKey: Boolean(process.env.URLHAUS_AUTH_KEY),
    hasVirusTotalKey: Boolean(process.env.VIRUSTOTAL_API_KEY)
  });
});

/* ---------------- Complaints API ---------------- */
app.get('/api/complaints', requireAdmin, async (req, res) => {
  try {
    const items = await db.listComplaints({
      status: cleanStr(req.query.status, 40),
      type: cleanStr(req.query.type, 60),
      q: cleanStr(req.query.q, 120)
    });
    res.json({ complaints: items });
  } catch (err) {
    console.error('GET /api/complaints failed:', err);
    res.status(500).json({ error: 'Failed to load complaints from database.' });
  }
});

// Public endpoint so any visitor can register a complaint into the DB
app.post('/api/complaints', async (req, res) => {
  try {
    const b = req.body || {};
    const type = ALLOWED_COMPLAINT_TYPES.has(b.type) ? b.type : 'Scam Report';
    const priority = ALLOWED_PRIORITIES.has(b.priority) ? b.priority : 'Medium';
    const summary = cleanStr(b.summary, 2500);
    const utr = cleanStr(b.utr, 40).toUpperCase();
    const vpa = cleanStr(b.vpa, 120).toLowerCase();

    if (!summary && !utr && !vpa) {
      return res.status(400).json({ error: 'Please provide at least a description, UTR, or suspect UPI ID.' });
    }

    const created = await db.createComplaint({
      txnId: cleanStr(b.txnId, 40),
      type,
      priority,
      victimName: cleanStr(b.victimName, 120),
      victimContact: cleanStr(b.victimContact, 120),
      utr,
      vpa,
      amount: cleanAmount(b.amount),
      category: cleanStr(b.category, 80) || 'Suspicious',
      bank: cleanStr(b.bank, 120),
      summary
    });

    res.status(201).json({ complaint: created });
  } catch (err) {
    console.error('POST /api/complaints failed:', err);
    res.status(500).json({ error: 'Failed to save complaint to database.' });
  }
});

app.patch('/api/complaints/:id', requireAdmin, async (req, res) => {
  try {
    const id = cleanStr(req.params.id, 40);
    const patch = {};
    if (req.body?.status) {
      if (!ALLOWED_COMPLAINT_STATUSES.has(req.body.status)) {
        return res.status(400).json({ error: 'Invalid complaint status.' });
      }
      patch.status = req.body.status;
    }
    if (req.body?.priority) {
      if (!ALLOWED_PRIORITIES.has(req.body.priority)) {
        return res.status(400).json({ error: 'Invalid complaint priority.' });
      }
      patch.priority = req.body.priority;
    }
    const updated = await db.updateComplaint(id, patch);
    if (!updated) return res.status(404).json({ error: 'Complaint not found.' });
    res.json({ complaint: updated });
  } catch (err) {
    console.error('PATCH /api/complaints/:id failed:', err);
    res.status(500).json({ error: 'Failed to update complaint.' });
  }
});

app.delete('/api/complaints/:id', requireAdmin, async (req, res) => {
  try {
    const ok = await db.deleteComplaint(cleanStr(req.params.id, 40));
    if (!ok) return res.status(404).json({ error: 'Complaint not found.' });
    res.json({ deleted: true });
  } catch (err) {
    console.error('DELETE /api/complaints/:id failed:', err);
    res.status(500).json({ error: 'Failed to delete complaint.' });
  }
});

/* ---------------- Transactions API ---------------- */
app.get('/api/transactions', requireAdmin, async (_req, res) => {
  try {
    const items = await db.listTransactions();
    res.json({ transactions: items });
  } catch (err) {
    console.error('GET /api/transactions failed:', err);
    res.status(500).json({ error: 'Failed to load transactions.' });
  }
});

app.post('/api/transactions', requireAdmin, async (req, res) => {
  try {
    const b = req.body || {};
    const riskScore = Math.max(0, Math.min(100, Math.round(Number(b.riskScore) || 0)));
    const riskLevel = ['high', 'medium', 'low'].includes(b.riskLevel)
      ? b.riskLevel
      : riskScore >= 65 ? 'high' : riskScore >= 30 ? 'medium' : 'low';
    const status = ALLOWED_TXN_STATUSES.has(b.status) ? b.status : 'Pending';

    const created = await db.createTransaction({
      inputType: ['message', 'upi_link', 'utr'].includes(b.inputType) ? b.inputType : 'message',
      rawInput: cleanStr(b.rawInput, 5000),
      utr: cleanStr(b.utr, 40).toUpperCase(),
      utrFormat: cleanStr(b.utrFormat, 80),
      vpa: cleanStr(b.vpa, 120).toLowerCase(),
      payeeName: cleanStr(b.payeeName, 120),
      amount: cleanAmount(b.amount),
      direction: cleanStr(b.direction, 40) || 'Unknown',
      bank: cleanStr(b.bank, 120),
      phones: Array.isArray(b.phones) ? b.phones.slice(0, 10).map((p) => cleanStr(p, 30)) : [],
      urls: Array.isArray(b.urls) ? b.urls.slice(0, 10).map((u) => cleanStr(u, 300)) : [],
      note: cleanStr(b.note, 500),
      category: cleanStr(b.category, 80) || 'Pending Verification',
      riskScore,
      riskLevel,
      status,
      signals: Array.isArray(b.signals) ? b.signals.slice(0, 20) : [],
      aiSummary: cleanStr(b.aiSummary, 1500)
    });

    res.status(201).json({ transaction: created });
  } catch (err) {
    console.error('POST /api/transactions failed:', err);
    res.status(500).json({ error: 'Failed to save transaction.' });
  }
});

app.patch('/api/transactions/:id', requireAdmin, async (req, res) => {
  try {
    const patch = {};
    if (req.body?.status && ALLOWED_TXN_STATUSES.has(req.body.status)) patch.status = req.body.status;
    if (req.body?.category) patch.category = cleanStr(req.body.category, 80);
    const updated = await db.updateTransaction(cleanStr(req.params.id, 40), patch);
    if (!updated) return res.status(404).json({ error: 'Transaction not found.' });
    res.json({ transaction: updated });
  } catch (err) {
    console.error('PATCH /api/transactions/:id failed:', err);
    res.status(500).json({ error: 'Failed to update transaction.' });
  }
});

app.delete('/api/transactions/:id', requireAdmin, async (req, res) => {
  try {
    const ok = await db.deleteTransaction(cleanStr(req.params.id, 40));
    if (!ok) return res.status(404).json({ error: 'Transaction not found.' });
    res.json({ deleted: true });
  } catch (err) {
    console.error('DELETE /api/transactions/:id failed:', err);
    res.status(500).json({ error: 'Failed to delete transaction.' });
  }
});

/* ---------------- Gemini AI Proxy ---------------- */
app.post('/api/ai-analyze', async (req, res) => {
  try {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) return res.status(400).json({ error: 'GEMINI_API_KEY not configured on server.' });

    const { input, localAnalysis, model } = req.body || {};
    if (!input || typeof input !== 'string') {
      return res.status(400).json({ error: 'Missing "input" text.' });
    }

    const chosenModel = model || process.env.GEMINI_MODEL || 'gemini-helium';
    const prompt = [
      'You are an expert Indian UPI, banking, and cyber-fraud analyst.',
      'Analyze this message/UPI link/UTR and respond with ONLY valid JSON:',
      '{"is_scam":boolean,"risk_score":0-100,"category":"UPI Scam / Phishing | Fake Refund | KYC / Bank Impersonation | Loan / Job / Task Scam | Duplicate / Replay UTR | Suspicious | Pending Verification | Legit Payment","confidence":"High | Medium | Low","language_detected":"English | Hinglish | Hindi | Other","explanation_hinglish":"2-3 clear sentences in Hinglish","red_flags":["..."],"recommended_action":"...","extracted_entities":{"utr":"","vpa":"","amount":null,"payee_name":"","phones":[],"urls":[]}}',
      '',
      `Input:\n"""\n${input.slice(0, 4000)}\n"""`,
      `Pre-extracted: ${JSON.stringify(localAnalysis || {})}`
    ].join('\n');

    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(chosenModel)}:generateContent`;
    const resp = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-goog-api-key': apiKey
      },
      body: JSON.stringify({
        contents: [{ parts: [{ text: prompt }] }],
        generationConfig: { temperature: 0.2, responseMimeType: 'application/json' }
      })
    });
    const data = await resp.json();
    if (!resp.ok) return res.status(resp.status).json({ error: data?.error?.message || 'Gemini error' });

    const text = data?.candidates?.[0]?.content?.parts?.map((p) => p.text || '').join('') || '';
    const jsonMatch = text.match(/\{[\s\S]*\}/);
    if (!jsonMatch) return res.status(502).json({ error: 'Model did not return valid JSON.' });
    res.json(JSON.parse(jsonMatch[0]));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/* ---------------- Threat Intel Proxy ---------------- */
app.post('/api/threat-check', async (req, res) => {
  try {
    const urls = Array.isArray(req.body?.urls) ? req.body.urls.slice(0, 10) : [];
    if (!urls.length) return res.json({ results: [] });

    const results = [];

    if (process.env.SAFE_BROWSING_API_KEY) {
      const sbUrl = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(process.env.SAFE_BROWSING_API_KEY)}`;
      const r = await fetch(sbUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client: { clientId: 'suraksha-x-proxy', clientVersion: '2.0.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: urls.map((u) => ({ url: u }))
          }
        })
      });
      const d = await r.json().catch(() => ({}));
      const hitsMap = new Map((d.matches || []).map((m) => [m.threat?.url, m.threatType]));
      for (const u of urls) {
        results.push({
          provider: 'Google Safe Browsing',
          url: u,
          verdict: hitsMap.has(u) ? 'malicious' : 'clean',
          detail: hitsMap.has(u) ? `Flagged as ${hitsMap.get(u)}` : 'No match found'
        });
      }
    }

    if (process.env.URLHAUS_AUTH_KEY) {
      for (const u of urls) {
        const body = new URLSearchParams({ url: u });
        const r = await fetch('https://urlhaus-api.abuse.ch/v1/url/', {
          method: 'POST',
          headers: { 'Auth-Key': process.env.URLHAUS_AUTH_KEY },
          body
        });
        const d = await r.json().catch(() => ({}));
        if (d.query_status === 'ok') {
          results.push({
            provider: 'URLhaus (abuse.ch)',
            url: u,
            verdict: 'malicious',
            detail: `Status: ${d.url_status || 'listed'} · Threat: ${d.threat || 'malware/phishing'}`
          });
        } else {
          results.push({
            provider: 'URLhaus (abuse.ch)',
            url: u,
            verdict: 'clean',
            detail: d.query_status || 'Not listed'
          });
        }
      }
    }

    if (process.env.VIRUSTOTAL_API_KEY) {
      for (const u of urls) {
        const urlId = Buffer.from(u).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
        const r = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
          headers: { 'x-apikey': process.env.VIRUSTOTAL_API_KEY }
        });
        if (r.status === 404) {
          results.push({ provider: 'VirusTotal', url: u, verdict: 'clean', detail: 'Not previously scanned in VT' });
          continue;
        }
        const d = await r.json().catch(() => ({}));
        const stats = d?.data?.attributes?.last_analysis_stats || {};
        const bad = (stats.malicious || 0) + (stats.suspicious || 0);
        results.push({
          provider: 'VirusTotal',
          url: u,
          verdict: bad > 0 ? 'malicious' : 'clean',
          detail: `${stats.malicious || 0} malicious, ${stats.suspicious || 0} suspicious engines`
        });
      }
    }

    res.json({ results });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/* ---------------- Start ---------------- */
db.init()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`SURAKSHA-X API listening on http://localhost:${PORT} (db: ${db.getType()})`);
    });
  })
  .catch((err) => {
    console.error('Failed to initialize database:', err);
    process.exit(1);
  });
