/* SURAKSHA-X — Real API Integrations (Gemini AI, Safe Browsing, Proxy Threat Intel) & Real Data Importer */
(function (global) {
  'use strict';

  const CFG_SESSION_KEY = 'scamguard_api_config_session_v1';
  const CFG_LOCAL_KEY = 'scamguard_api_config_local_v1';

  const DEFAULT_CONFIG = {
    storageMode: 'session', // 'session' (safer) | 'local' (remember across restarts)
    geminiApiKey: '',
    geminiModel: 'gemini-helium',
    autoRunAi: false,
    safeBrowsingApiKey: '',
    autoCheckUrls: true,
    proxyUrl: 'https://suraksha-x-api.onrender.com', // Default live backend URL (override with http://localhost:8787 for local dev)
    adminToken: '' // Optional: required only if ADMIN_TOKEN is set on the backend
  };

  function loadConfig() {
    try {
      const sRaw = sessionStorage.getItem(CFG_SESSION_KEY);
      if (sRaw) {
        const parsed = JSON.parse(sRaw);
        return { ...DEFAULT_CONFIG, ...parsed, proxyUrl: parsed.proxyUrl || DEFAULT_CONFIG.proxyUrl, storageMode: 'session' };
      }
      const lRaw = localStorage.getItem(CFG_LOCAL_KEY);
      if (lRaw) {
        const parsed = JSON.parse(lRaw);
        return { ...DEFAULT_CONFIG, ...parsed, proxyUrl: parsed.proxyUrl || DEFAULT_CONFIG.proxyUrl, storageMode: 'local' };
      }
    } catch {
      // ignore storage errors
    }
    return { ...DEFAULT_CONFIG };
  }

  function saveConfig(cfg) {
    const clean = {
      storageMode: cfg.storageMode === 'local' ? 'local' : 'session',
      geminiApiKey: String(cfg.geminiApiKey || '').trim(),
      geminiModel: String(cfg.geminiModel || 'gemini-helium').trim() || 'gemini-helium',
      autoRunAi: Boolean(cfg.autoRunAi),
      safeBrowsingApiKey: String(cfg.safeBrowsingApiKey || '').trim(),
      autoCheckUrls: cfg.autoCheckUrls !== false,
      proxyUrl: String(cfg.proxyUrl || '').trim().replace(/\/+$/, ''),
      adminToken: String(cfg.adminToken || '').trim()
    };
    try {
      sessionStorage.removeItem(CFG_SESSION_KEY);
      localStorage.removeItem(CFG_LOCAL_KEY);
      if (clean.storageMode === 'local') {
        localStorage.setItem(CFG_LOCAL_KEY, JSON.stringify(clean));
      } else {
        sessionStorage.setItem(CFG_SESSION_KEY, JSON.stringify(clean));
      }
    } catch (err) {
      console.error('Failed to save integration config:', err);
    }
    return clean;
  }

  function clearConfig() {
    try {
      sessionStorage.removeItem(CFG_SESSION_KEY);
      localStorage.removeItem(CFG_LOCAL_KEY);
    } catch {
      // ignore
    }
    return { ...DEFAULT_CONFIG };
  }

  function extractJsonBlock(text) {
    const raw = String(text || '').trim();
    try {
      return JSON.parse(raw);
    } catch {
      const fenced = raw.match(/```(?:json)?\s*([\s\S]*?)```/i);
      if (fenced && fenced[1]) {
        return JSON.parse(fenced[1].trim());
      }
      const start = raw.indexOf('{');
      const end = raw.lastIndexOf('}');
      if (start !== -1 && end > start) {
        return JSON.parse(raw.slice(start, end + 1));
      }
      throw new Error('AI response did not return valid JSON.');
    }
  }

  function buildAiPrompt(rawInput, localAnalysis) {
    const allowedCategories = (global.ScamGuardData?.CATEGORIES || []).map((c) => c.id);
    return [
      'You are an expert Indian UPI, banking, and cyber-fraud analyst.',
      'Analyze the following suspicious SMS / WhatsApp message / UPI link / UTR number.',
      'Detect Hinglish, Hindi, English, and regional social-engineering tricks (fake refund/cashback, enter UPI PIN to receive, KYC expiry, electricity bill cut, Telegram/prepaid job task, digital arrest, APK phishing, loan fee scam, duplicate screenshot UTR).',
      '',
      `Allowed categories: ${allowedCategories.join(' | ')}`,
      '',
      'Raw input to inspect:',
      '"""',
      String(rawInput || '').slice(0, 4000),
      '"""',
      '',
      'Local rule-engine pre-extraction (verify & correct if needed):',
      JSON.stringify({
        inputType: localAnalysis?.inputType,
        utr: localAnalysis?.utr,
        vpa: localAnalysis?.vpa,
        amount: localAnalysis?.amount,
        urls: localAnalysis?.urls,
        phones: localAnalysis?.phones,
        localRiskScore: localAnalysis?.riskScore,
        localCategory: localAnalysis?.category
      }),
      '',
      'Respond with ONLY a single valid JSON object matching this exact schema (no extra commentary):',
      '{',
      '  "is_scam": true,',
      '  "risk_score": 0,',
      '  "category": "one of Allowed categories",',
      '  "confidence": "High | Medium | Low",',
      '  "language_detected": "English | Hinglish | Hindi | Other",',
      '  "explanation_hinglish": "2-3 concise sentences explaining clearly in easy Hinglish why this is risky or safe.",',
      '  "red_flags": ["short specific red flag 1", "short specific red flag 2"],',
      '  "recommended_action": "Clear next step for the user (e.g., do not enter PIN, call 1930, verify in bank app).",',
      '  "extracted_entities": {',
      '    "utr": "",',
      '    "vpa": "",',
      '    "amount": null,',
      '    "payee_name": "",',
      '    "phones": [],',
      '    "urls": []',
      '  }',
      '}'
    ].join('\n');
  }

  /* ---------------- Gemini AI Analyzer ---------------- */
  async function analyzeWithAI(rawInput, localAnalysis, config) {
    const prompt = buildAiPrompt(rawInput, localAnalysis);

    // Prefer backend proxy when configured (keeps API key off the client!)
    if (config.proxyUrl) {
      const resp = await fetch(`${config.proxyUrl}/api/ai-analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ input: rawInput, localAnalysis, model: config.geminiModel })
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) throw new Error(data.error || `Proxy AI error (${resp.status})`);
      return { ...data, source: `Proxy · ${config.geminiModel}` };
    }

    if (!config.geminiApiKey) {
      throw new Error('Add your Gemini API Key (or Backend Proxy URL) in "AI & Real Data".');
    }

    const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(config.geminiModel)}:generateContent`;
    const body = {
      contents: [{ parts: [{ text: prompt }] }],
      generationConfig: {
        temperature: 0.2,
        responseMimeType: 'application/json'
      }
    };

    const resp = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-goog-api-key': config.geminiApiKey
      },
      body: JSON.stringify(body)
    });

    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const apiMsg = data?.error?.message || `HTTP ${resp.status}`;
      throw new Error(`Gemini API error: ${apiMsg}`);
    }

    const text = data?.candidates?.[0]?.content?.parts?.map((p) => p.text || '').join('') || '';
    if (!text) throw new Error('Gemini returned an empty response (possibly safety-blocked).');

    const parsed = extractJsonBlock(text);
    const validCats = (global.ScamGuardData?.CATEGORIES || []).map((c) => c.id);
    const safeCat = validCats.includes(parsed.category) ? parsed.category : (localAnalysis?.category || 'Suspicious');

    return {
      is_scam: Boolean(parsed.is_scam),
      risk_score: Math.max(0, Math.min(100, Math.round(Number(parsed.risk_score) || 0))),
      category: safeCat,
      confidence: parsed.confidence || 'Medium',
      language_detected: parsed.language_detected || 'Unknown',
      explanation_hinglish: String(parsed.explanation_hinglish || ''),
      red_flags: Array.isArray(parsed.red_flags) ? parsed.red_flags.slice(0, 6).map(String) : [],
      recommended_action: String(parsed.recommended_action || ''),
      extracted_entities: parsed.extracted_entities || {},
      source: `Gemini · ${config.geminiModel}`
    };
  }

  async function testAiConnection(config) {
    if (config.proxyUrl) {
      const r = await fetch(`${config.proxyUrl}/api/health`);
      const d = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(`Proxy unreachable (${r.status})`);
      return `Proxy connected! Gemini key on server: ${d.hasGeminiKey ? 'Yes' : 'No'}, URLhaus: ${d.hasUrlhausKey ? 'Yes' : 'No'}, VT: ${d.hasVirusTotalKey ? 'Yes' : 'No'}`;
    }
    if (!config.geminiApiKey) throw new Error('Enter your Gemini API Key first.');

    const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(config.geminiModel)}:generateContent`;
    const r = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-goog-api-key': config.geminiApiKey
      },
      body: JSON.stringify({
        contents: [{ parts: [{ text: 'Reply with exact JSON: {"ok":true}' }] }],
        generationConfig: { temperature: 0, maxOutputTokens: 32 }
      })
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d?.error?.message || `HTTP ${r.status}`);
    return `Gemini API connected successfully (${config.geminiModel})!`;
  }

  /* ---------------- Google Safe Browsing v4 + Proxy Threat Intel ---------------- */
  async function checkUrlsThreatIntel(urls, config) {
    const unique = [...new Set((urls || []).filter((u) => /^https?:\/\//i.test(u)))];
    if (!unique.length) return [];

    const results = [];

    // 1. Google Safe Browsing v4 (via Proxy or direct free browser key)
    if (config.proxyUrl) {
      try {
        const r = await fetch(`${config.proxyUrl}/api/threat-check`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ urls: unique })
        });
        const d = await r.json().catch(() => ({}));
        if (r.ok && Array.isArray(d.results)) {
          return d.results;
        }
        results.push({ provider: 'Backend Proxy', url: unique[0], verdict: 'error', detail: d.error || `HTTP ${r.status}` });
      } catch (err) {
        results.push({ provider: 'Backend Proxy', url: unique[0], verdict: 'error', detail: err.message });
      }
    }

    if (config.safeBrowsingApiKey) {
      try {
        const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(config.safeBrowsingApiKey)}`;
        const r = await fetch(endpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            client: { clientId: 'suraksha-x-dashboard', clientVersion: '2.0.0' },
            threatInfo: {
              threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
              platformTypes: ['ANY_PLATFORM'],
              threatEntryTypes: ['URL'],
              threatEntries: unique.map((url) => ({ url }))
            }
          })
        });
        const d = await r.json().catch(() => ({}));
        if (!r.ok) {
          throw new Error(d?.error?.message || `HTTP ${r.status}`);
        }
        const matchedMap = new Map();
        for (const m of d.matches || []) {
          const matchedUrl = m?.threat?.url;
          if (matchedUrl) matchedMap.set(matchedUrl, m.threatType || 'THREAT_MATCH');
        }
        for (const u of unique) {
          if (matchedMap.has(u)) {
            results.push({
              provider: 'Google Safe Browsing',
              url: u,
              verdict: 'malicious',
              detail: `Flagged as ${matchedMap.get(u)}`
            });
          } else {
            results.push({
              provider: 'Google Safe Browsing',
              url: u,
              verdict: 'clean',
              detail: 'No known match in Google Safe Browsing lists'
            });
          }
        }
      } catch (err) {
        results.push({
          provider: 'Google Safe Browsing',
          url: unique.join(', '),
          verdict: 'error',
          detail: err.message
        });
      }
    }

    return results;
  }

  async function testSafeBrowsing(config) {
    if (!config.safeBrowsingApiKey) throw new Error('Enter your Google Safe Browsing API Key first.');
    // Official Google Safe Browsing test URL (never visit it in browser)
    const testUrl = 'http://testsafebrowsing.appspot.com/s/phishing.html';
    const res = await checkUrlsThreatIntel([testUrl], { ...config, proxyUrl: '' });
    const hit = res[0];
    if (!hit) throw new Error('No response from Safe Browsing.');
    if (hit.verdict === 'error') throw new Error(hit.detail);
    return hit.verdict === 'malicious'
      ? 'Google Safe Browsing v4 verified (test phishing URL correctly detected)!'
      : 'Connected to Google Safe Browsing v4!';
  }

  /* ---------------- Real Data Importer (CSV / JSON / TXT) ---------------- */
  function parseCSV(text) {
    const rows = [];
    let row = [];
    let field = '';
    let inQuotes = false;
    const input = String(text || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');

    for (let i = 0; i < input.length; i++) {
      const ch = input[i];
      const next = input[i + 1];

      if (inQuotes) {
        if (ch === '"' && next === '"') {
          field += '"';
          i++;
        } else if (ch === '"') {
          inQuotes = false;
        } else {
          field += ch;
        }
      } else {
        if (ch === '"') {
          inQuotes = true;
        } else if (ch === ',') {
          row.push(field.trim());
          field = '';
        } else if (ch === '\n') {
          row.push(field.trim());
          if (row.some((cell) => cell !== '')) rows.push(row);
          row = [];
          field = '';
        } else {
          field += ch;
        }
      }
    }
    row.push(field.trim());
    if (row.some((cell) => cell !== '')) rows.push(row);
    return rows;
  }

  function findCol(headers, candidates) {
    const lower = headers.map((h) => h.toLowerCase().trim());
    for (const c of candidates) {
      const idx = lower.findIndex((h) => h === c || h.includes(c));
      if (idx !== -1) return idx;
    }
    return -1;
  }

  function detectImportFormat(filename, rawText, requestedMode) {
    const name = String(filename || '').toLowerCase();
    const trimmed = String(rawText || '').trim();
    if (requestedMode && requestedMode !== 'auto') return requestedMode;

    if (name.endsWith('.json') || trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        const j = JSON.parse(trimmed);
        if (j && (Array.isArray(j.transactions) || Array.isArray(j.complaints) || Array.isArray(j.watchlist))) {
          return 'backup_json';
        }
        if (Array.isArray(j) && j.length && (typeof j[0] === 'string' || j[0].value || j[0].vpa || j[0].url)) {
          return 'watchlist';
        }
        return 'backup_json';
      } catch {
        // fall through
      }
    }

    // URLhaus CSV header style or plain indicator list
    if (/urlhaus|malware_download|threat\s*feed/i.test(trimmed.slice(0, 600))) return 'watchlist';
    if (name.endsWith('.txt')) return 'watchlist';

    const firstLine = (trimmed.split('\n')[0] || '').toLowerCase();
    if (/(narration|description|remarks|debit|credit|withdrawal|deposit|utr|rrn|value date|txn date)/i.test(firstLine)) {
      return 'bank_csv';
    }
    if (/(v1,v2|sms|message|text|spam|ham|label)/i.test(firstLine)) {
      return 'sms_csv';
    }
    if (/(url|domain|vpa|upi|indicator|host)/i.test(firstLine)) {
      return 'watchlist';
    }
    return 'sms_csv';
  }

  function parseImportPayload(filename, rawText, requestedMode, state) {
    const mode = detectImportFormat(filename, rawText, requestedMode);
    const MAX_ROWS = 500;
    const parser = global.ScamGuardParser;
    const D = global.ScamGuardData;

    if (mode === 'backup_json') {
      const parsed = JSON.parse(rawText);
      const txns = Array.isArray(parsed.transactions) ? parsed.transactions : (Array.isArray(parsed) ? parsed : []);
      const watch = Array.isArray(parsed.watchlist) ? parsed.watchlist : [];
      const cmps = Array.isArray(parsed.complaints) ? parsed.complaints : [];
      return {
        mode,
        label: 'SURAKSHA-X JSON Backup',
        summary: `Found ${txns.length} transactions, ${cmps.length} complaints, ${watch.length} watchlist items`,
        transactions: txns.slice(0, MAX_ROWS),
        complaints: cmps.slice(0, MAX_ROWS),
        watchlist: watch.slice(0, MAX_ROWS),
        previewRows: txns.slice(0, 5).map((t) => [t.id || 'TXN', t.utr || t.vpa || '—', t.category || '—', D.formatINR(t.amount)])
      };
    }

    if (mode === 'watchlist') {
      const trimmed = String(rawText || '').trim();
      const indicators = [];
      if (trimmed.startsWith('[')) {
        const arr = JSON.parse(trimmed);
        for (const item of arr) {
          if (typeof item === 'string') indicators.push({ value: item.trim(), reason: `Imported from ${filename}` });
          else if (item && (item.value || item.vpa || item.url || item.domain)) {
            indicators.push({
              value: String(item.value || item.vpa || item.url || item.domain).trim(),
              reason: String(item.reason || item.threat || item.category || `Imported from ${filename}`)
            });
          }
        }
      } else {
        const lines = trimmed.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
        const looksCsv = lines[0] && lines[0].includes(',');
        if (looksCsv) {
          const rows = parseCSV(lines.join('\n'));
          const header = rows[0] || [];
          const valIdx = findCol(header, ['url', 'vpa', 'upi', 'domain', 'host', 'indicator', 'value']);
          const reasonIdx = findCol(header, ['threat', 'reason', 'tag', 'category', 'source']);
          const start = valIdx !== -1 ? 1 : 0;
          const col = valIdx !== -1 ? valIdx : 0;
          for (let i = start; i < rows.length && indicators.length < MAX_ROWS; i++) {
            const val = (rows[i][col] || '').trim();
            if (!val || val.length < 4) continue;
            const reason = reasonIdx !== -1 && rows[i][reasonIdx] ? rows[i][reasonIdx] : `Imported feed (${filename})`;
            indicators.push({ value: val, reason });
          }
        } else {
          for (const line of lines.slice(0, MAX_ROWS)) {
            if (line.length >= 4) indicators.push({ value: line, reason: `Imported from ${filename}` });
          }
        }
      }

      // Dedupe inside batch
      const seen = new Set();
      const unique = indicators.filter((it) => {
        const k = it.value.toLowerCase();
        if (seen.has(k)) return false;
        seen.add(k);
        return true;
      });

      return {
        mode,
        label: 'Watchlist / Threat Feed (VPAs, Domains, URLs)',
        summary: `Ready to import ${unique.length} unique suspicious indicators (max ${MAX_ROWS}/batch)`,
        transactions: [],
        complaints: [],
        watchlist: unique,
        previewRows: unique.slice(0, 5).map((w) => [w.value, w.reason, 'Watchlist', '+50 pts'])
      };
    }

    // CSV-based Bank Statement or SMS Dataset
    const rows = parseCSV(rawText);
    if (rows.length < 2) throw new Error('CSV needs a header row and at least one data row.');
    const headers = rows[0];
    const dataRows = rows.slice(1, MAX_ROWS + 1);
    const transactions = [];

    if (mode === 'bank_csv') {
      const descIdx = findCol(headers, ['narration', 'description', 'remarks', 'particulars', 'details', 'message']);
      const amtIdx = findCol(headers, ['amount', 'debit', 'withdrawal', 'txn amount']);
      const creditIdx = findCol(headers, ['credit', 'deposit']);
      const utrIdx = findCol(headers, ['utr', 'rrn', 'ref', 'chq', 'reference']);
      const dateIdx = findCol(headers, ['date', 'txn date', 'value date']);
      const vpaIdx = findCol(headers, ['vpa', 'upi']);

      for (const r of dataRows) {
        const rawParts = [
          descIdx !== -1 ? r[descIdx] : r.join(' '),
          utrIdx !== -1 && r[utrIdx] ? `UTR ${r[utrIdx]}` : '',
          vpaIdx !== -1 && r[vpaIdx] ? r[vpaIdx] : '',
          amtIdx !== -1 && r[amtIdx] ? `Rs. ${r[amtIdx]}` : (creditIdx !== -1 && r[creditIdx] ? `Rs. ${r[creditIdx]}` : '')
        ].filter(Boolean).join(' | ');

        if (!rawParts.trim()) continue;
        const analysis = parser.analyzeInput(rawParts, { state, modeHint: 'message' });
        const parsedDate = dateIdx !== -1 && r[dateIdx] ? new Date(r[dateIdx]) : null;
        const createdAt = parsedDate && !Number.isNaN(parsedDate.getTime()) ? parsedDate.toISOString() : new Date().toISOString();

        transactions.push({
          ...analysis,
          createdAt,
          note: `Imported from ${filename}`,
          status: analysis.riskLevel === 'high' ? 'Flagged' : analysis.riskLevel === 'medium' ? 'Pending' : 'Reviewed'
        });
      }

      return {
        mode,
        label: 'Bank / UPI Statement CSV',
        summary: `Parsed ${transactions.length} real statement rows (columns detected: ${headers.slice(0, 6).join(', ')})`,
        transactions,
        complaints: [],
        watchlist: [],
        previewRows: transactions.slice(0, 5).map((t) => [t.utr || '—', t.vpa || t.bank || '—', t.category, D.formatINR(t.amount)])
      };
    }

    // SMS / Spam Dataset CSV (e.g., Kaggle v1/v2 or label/message)
    const msgIdx = findCol(headers, ['message', 'text', 'sms', 'v2', 'content', 'body']);
    const lblIdx = findCol(headers, ['label', 'class', 'category', 'v1', 'type']);
    const textCol = msgIdx !== -1 ? msgIdx : (headers.length >= 2 ? 1 : 0);

    for (const r of dataRows) {
      const msg = (r[textCol] || '').trim();
      if (!msg) continue;
      const datasetLabel = lblIdx !== -1 ? String(r[lblIdx] || '').trim().toLowerCase() : '';
      const analysis = parser.analyzeInput(msg, { state, modeHint: 'auto' });

      // If imported from a labeled spam dataset, boost score mildly for known spam rows
      if (datasetLabel === 'spam' || datasetLabel === 'fraud' || datasetLabel === 'scam') {
        if (analysis.riskScore < 55) {
          analysis.riskScore = Math.max(analysis.riskScore, 62);
          analysis.riskLevel = 'medium';
          if (analysis.category === 'Legit Payment' || analysis.category === 'Pending Verification') {
            analysis.category = 'Suspicious';
          }
          analysis.signals.push({ label: `Source dataset label: "${datasetLabel}"`, severity: 'medium', points: 20 });
        }
      }

      transactions.push({
        ...analysis,
        createdAt: new Date().toISOString(),
        note: `Imported from ${filename}${datasetLabel ? ` [label: ${datasetLabel}]` : ''}`,
        status: analysis.riskLevel === 'high' ? 'Flagged' : analysis.riskLevel === 'medium' ? 'Pending' : 'Safe'
      });
    }

    return {
      mode,
      label: 'SMS / Spam Dataset CSV',
      summary: `Parsed ${transactions.length} messages (text col: "${headers[textCol] || textCol}")`,
      transactions,
      complaints: [],
      watchlist: [],
      previewRows: transactions.slice(0, 5).map((t) => [t.rawInput.slice(0, 42) + (t.rawInput.length > 42 ? '…' : ''), t.vpa || t.utr || '—', t.category, `${t.riskScore}/100`])
    };
  }

  const SAMPLE_TEMPLATES = {
    bank_csv: {
      name: 'sample-bank-statement.csv',
      content: [
        'Date,Narration,UTR,Amount',
        '2026-12-20,"UPI/Swiggy/swiggy.upi@icici/Food order",435511223344,640',
        '2026-12-21,"UPI/refund.helpdesk@ybl/Refund verify enter PIN",435511223355,4999',
        '2026-12-22,"UPI/taskreward.in@paytm/Telegram prepaid task",435511223366,3500',
        '2026-12-23,"UPI/Flipkart/flipkart@axl/Order payment",435511223377,2199'
      ].join('\n')
    },
    sms_csv: {
      name: 'sample-sms-dataset.csv',
      content: [
        'label,message',
        'spam,"URGENT! Your SBI KYC expired. Account will be blocked today. Update at http://kyc-sbi-verify.xyz"',
        'spam,"Earn Rs 5000 daily income from home via Telegram task! Deposit Rs 2000 to starter.job@paytm"',
        'ham,"Rs. 450.00 debited from A/c XX1234 to Zomato (zomato@hdfcbank) UPI Ref 435600998877."'
      ].join('\n')
    },
    watchlist_csv: {
      name: 'sample-watchlist-feed.csv',
      content: [
        'indicator,threat',
        'fake-cashback-claim@ybl,Reported cashback collect scam',
        'sbi-kyc-alert.top,Phishing domain',
        'instant-loan-zero.xyz,Fake loan APK site'
      ].join('\n')
    }
  };

  /* ---------------- Backend Database REST Helpers ---------------- */
  function buildApiHeaders(config) {
    const headers = { 'Content-Type': 'application/json' };
    if (config?.adminToken) headers['x-admin-token'] = config.adminToken;
    return headers;
  }

  async function apiRequest(config, path, options = {}) {
    if (!config?.proxyUrl) throw new Error('Backend API URL not configured.');
    const resp = await fetch(`${config.proxyUrl}${path}`, {
      ...options,
      headers: { ...buildApiHeaders(config), ...(options.headers || {}) }
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || `Backend error (HTTP ${resp.status})`);
    return data;
  }

  async function checkBackendHealth(config) {
    return apiRequest(config, '/api/health', { method: 'GET' });
  }

  async function apiListComplaints(config) {
    const data = await apiRequest(config, '/api/complaints', { method: 'GET' });
    return Array.isArray(data.complaints) ? data.complaints : [];
  }

  async function apiCreateComplaint(config, complaint) {
    const data = await apiRequest(config, '/api/complaints', {
      method: 'POST',
      body: JSON.stringify(complaint)
    });
    return data.complaint;
  }

  async function apiUpdateComplaint(config, id, patch) {
    const data = await apiRequest(config, `/api/complaints/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(patch)
    });
    return data.complaint;
  }

  async function apiDeleteComplaint(config, id) {
    return apiRequest(config, `/api/complaints/${encodeURIComponent(id)}`, { method: 'DELETE' });
  }

  async function apiListTransactions(config) {
    const data = await apiRequest(config, '/api/transactions', { method: 'GET' });
    return Array.isArray(data.transactions) ? data.transactions : [];
  }

  async function apiCreateTransaction(config, txn) {
    const data = await apiRequest(config, '/api/transactions', {
      method: 'POST',
      body: JSON.stringify(txn)
    });
    return data.transaction;
  }

  async function apiUpdateTransaction(config, id, patch) {
    const data = await apiRequest(config, `/api/transactions/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(patch)
    });
    return data.transaction;
  }

  async function apiDeleteTransaction(config, id) {
    return apiRequest(config, `/api/transactions/${encodeURIComponent(id)}`, { method: 'DELETE' });
  }

  global.ScamGuardIntegrations = {
    DEFAULT_CONFIG,
    loadConfig,
    saveConfig,
    clearConfig,
    analyzeWithAI,
    testAiConnection,
    checkUrlsThreatIntel,
    testSafeBrowsing,
    parseImportPayload,
    SAMPLE_TEMPLATES,
    checkBackendHealth,
    apiListComplaints,
    apiCreateComplaint,
    apiUpdateComplaint,
    apiDeleteComplaint,
    apiListTransactions,
    apiCreateTransaction,
    apiUpdateTransaction,
    apiDeleteTransaction
  };
})(window);
