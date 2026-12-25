/* ScamGuard — Client-side extractor & scam risk scoring engine */
(function (global) {
  'use strict';

  const EMAIL_DOMAINS = new Set([
    'gmail.com', 'yahoo.com', 'yahoo.in', 'outlook.com', 'hotmail.com',
    'icloud.com', 'rediffmail.com', 'proton.me', 'protonmail.com', 'live.com',
    'msn.com', 'aol.com', 'zoho.com'
  ]);

  const VPA_HANDLE_BANKS = {
    ybl: 'PhonePe / Yes Bank (@ybl)',
    ibl: 'PhonePe / ICICI (@ibl)',
    axl: 'PhonePe / Axis (@axl)',
    okhdfcbank: 'Google Pay / HDFC (@okhdfcbank)',
    oksbi: 'Google Pay / SBI (@oksbi)',
    okicici: 'Google Pay / ICICI (@okicici)',
    okaxis: 'Google Pay / Axis (@okaxis)',
    paytm: 'Paytm (@paytm)',
    ptyes: 'Paytm / Yes Bank (@ptyes)',
    ptaxis: 'Paytm / Axis (@ptaxis)',
    pthdfc: 'Paytm / HDFC (@pthdfc)',
    ptsbi: 'Paytm / SBI (@ptsbi)',
    upi: 'BHIM UPI (@upi)',
    apl: 'Amazon Pay (@apl)',
    icici: 'ICICI Bank (@icici)',
    hdfcbank: 'HDFC Bank (@hdfcbank)',
    sbi: 'SBI (@sbi)',
    axisbank: 'Axis Bank (@axisbank)',
    kotak: 'Kotak Mahindra (@kotak)',
    indus: 'IndusInd (@indus)'
  };

  const BANK_KEYWORDS = [
    ['HDFC', /\bhdfc\b/i],
    ['SBI', /\bsbi\b|state bank/i],
    ['ICICI', /\bicici\b/i],
    ['Axis Bank', /\baxis\b/i],
    ['Kotak', /\bkotak\b/i],
    ['PNB', /\bpnb\b|punjab national/i],
    ['Bank of Baroda', /\bbob\b|bank of baroda/i],
    ['Canara Bank', /\bcanara\b/i],
    ['PhonePe', /\bphonepe\b/i],
    ['Google Pay', /\bgpay\b|google\s*pay/i],
    ['Paytm', /\bpaytm\b/i],
    ['Amazon Pay', /amazon\s*pay/i],
    ['CRED', /\bcred\b/i],
    ['BHIM', /\bbhim\b/i]
  ];

  const SUSPICIOUS_TLDS = /\.(xyz|top|click|site|online|club|vip|live|monster|cfd|shop|tk|ml|ga|gq|cf|buzz|loan|support|info)(\b|\/|$)/i;
  const SHORTENERS = /(bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|is\.gd|t\.co|shorturl\.at|rebrand\.ly)/i;

  function detectInputType(text, modeHint) {
    const trimmed = String(text || '').trim();
    if (!trimmed) return 'empty';
    if (modeHint && modeHint !== 'auto') return modeHint;

    if (/^upi:\/\/(pay|collect)\?/i.test(trimmed)) return 'upi_link';
    if (/^[A-Za-z0-9]{12,22}$/.test(trimmed) && /\d{8,}/.test(trimmed)) return 'utr';
    if (/^https?:\/\/\S+$/i.test(trimmed) && /upi|pay|pa=|refund|kyc/i.test(trimmed)) return 'upi_link';
    return 'message';
  }

  function classifyUtrFormat(utr) {
    if (!utr) return '';
    if (/^\d{12}$/.test(utr)) return '12-digit UPI / IMPS RRN';
    if (/^[A-Z]{4}\d{12,18}$/i.test(utr)) return 'NEFT / RTGS Bank Reference (IFSC prefix + digits)';
    if (/^[A-Z0-9]{16}$/i.test(utr)) return '16-char NEFT Reference';
    if (/^[A-Z0-9]{22}$/i.test(utr)) return '22-char RTGS Reference';
    if (/^[A-Z0-9]{12,22}$/i.test(utr)) return `${utr.length}-char Bank / Txn Reference`;
    return 'Unverified Reference Format';
  }

  function extractUtr(text) {
    const trimmed = String(text || '').trim();
    if (/^[A-Za-z0-9]{12,22}$/.test(trimmed) && /\d{8,}/.test(trimmed)) {
      return trimmed.toUpperCase();
    }

    const labelledPatterns = [
      /(?:utr|rrn|upi\s*ref(?:\s*no\.?)?|ref(?:\s*no\.?|\s*id)?|txn\s*(?:id|ref)|transaction\s*(?:id|ref)|imps\s*ref|neft\s*ref)\s*[:#\-]?\s*([A-Za-z0-9]{10,22})/i,
      /\b([A-Z]{4}[A-Z0-9]{12,18})\b/,
      /\b(\d{12})\b/
    ];

    for (const pattern of labelledPatterns) {
      const m = trimmed.match(pattern);
      if (m && m[1] && /\d{6,}/.test(m[1])) {
        // Avoid matching plain 10-digit Indian phone numbers as UTR
        if (/^[6-9]\d{9}$/.test(m[1])) continue;
        return m[1].toUpperCase();
      }
    }
    return '';
  }

  function extractAmount(text, upiParams) {
    if (upiParams && (upiParams.am || upiParams.mam)) {
      const val = parseFloat(upiParams.am || upiParams.mam);
      if (!Number.isNaN(val) && val >= 0) return val;
    }
    const regexes = [
      /(?:₹|rs\.?|inr)\s*([\d,]+(?:\.\d{1,2})?)/i,
      /(?:amount|amt|debited|credited|paid|received|deposit)\s*(?:of|is|:)?\s*(?:₹|rs\.?|inr)?\s*([\d,]+(?:\.\d{1,2})?)/i
    ];
    for (const rx of regexes) {
      const m = String(text || '').match(rx);
      if (m && m[1]) {
        const cleaned = parseFloat(m[1].replace(/,/g, ''));
        if (!Number.isNaN(cleaned) && cleaned > 0 && cleaned < 1e9) return cleaned;
      }
    }
    return null;
  }

  function extractVpasAndEmails(text) {
    const matches = String(text || '').match(/[a-zA-Z0-9._\-+]{2,}@[a-zA-Z0-9.\-]{2,}/g) || [];
    const vpas = [];
    const emails = [];
    for (const raw of matches) {
      const clean = raw.replace(/[.,;:!?)]+$/, '').toLowerCase();
      const domain = clean.split('@')[1] || '';
      if (EMAIL_DOMAINS.has(domain) || (domain.includes('.') && !/^\w+$/.test(domain))) {
        if (!emails.includes(clean)) emails.push(clean);
      } else {
        if (!vpas.includes(clean)) vpas.push(clean);
      }
    }
    return { vpas, emails };
  }

  function extractUrls(text) {
    const found = String(text || '').match(/https?:\/\/[^\s<>"')]+/gi) || [];
    return [...new Set(found.map((u) => u.replace(/[.,;!?]+$/, '')))];
  }

  function extractUpiLinks(text) {
    const found = String(text || '').match(/upi:\/\/(?:pay|collect)\?[^\s<>"')]+/gi) || [];
    return [...new Set(found.map((u) => u.replace(/[.,;!?]+$/, '')))];
  }

  function parseUpiParams(upiLink) {
    if (!upiLink) return null;
    try {
      const qIdx = upiLink.indexOf('?');
      if (qIdx === -1) return null;
      const query = upiLink.slice(qIdx + 1);
      const sp = new URLSearchParams(query);
      const params = {};
      for (const [k, v] of sp.entries()) {
        params[k.toLowerCase()] = v;
      }
      params._action = /^upi:\/\/collect/i.test(upiLink) ? 'collect' : 'pay';
      return params;
    } catch {
      return null;
    }
  }

  function extractPhones(text) {
    const rx = /(?:\+91[\s\-]?|0)?([6-9]\d{4}[\s\-]?\d{5})\b/g;
    const phones = new Set();
    let m;
    while ((m = rx.exec(String(text || ''))) !== null) {
      const digits = m[1].replace(/\D/g, '');
      if (digits.length === 10) phones.add(`+91${digits}`);
    }
    return [...phones];
  }

  function detectBank(text, vpa) {
    const banks = [];
    for (const [name, rx] of BANK_KEYWORDS) {
      if (rx.test(text)) banks.push(name);
    }
    if (vpa && vpa.includes('@')) {
      const handle = vpa.split('@')[1].toLowerCase();
      if (VPA_HANDLE_BANKS[handle]) {
        const label = VPA_HANDLE_BANKS[handle];
        if (!banks.some((b) => label.toLowerCase().includes(b.toLowerCase()))) {
          banks.push(label);
        }
      }
    }
    return banks.length ? banks.slice(0, 2).join(' / ') : '';
  }

  function detectDirection(text, upiParams) {
    if (upiParams && upiParams._action === 'collect') return 'Collect Request';
    if (/enter\s*(?:upi\s*)?pin\s*to\s*receive|refund\s*verify|collect\s*request|pay\s*to\s*receive/i.test(text)) {
      return 'Collect Request';
    }
    if (/\b(debited|sent|paid|withdrawn|deducted|transferred\s+to)\b/i.test(text)) return 'Debit';
    if (/\b(credited|received\s+from|deposited\s+into|refund\s+credited)\b/i.test(text)) return 'Credit';
    if (upiParams && upiParams.pa) return 'Payment / Collect Link';
    return 'Unknown';
  }

  function analyzeInput(rawText, options) {
    const text = String(rawText || '').trim();
    const state = options?.state || { transactions: [], watchlist: [], rules: [] };
    const modeHint = options?.modeHint || 'auto';
    const inputType = detectInputType(text, modeHint);

    const upiLinks = extractUpiLinks(text);
    const primaryUpiLink = upiLinks[0] || (inputType === 'upi_link' ? text : '');
    const upiParams = parseUpiParams(primaryUpiLink);

    const { vpas, emails } = extractVpasAndEmails(text);
    if (upiParams?.pa && !vpas.includes(upiParams.pa.toLowerCase())) {
      vpas.unshift(upiParams.pa.toLowerCase());
    }

    const urls = extractUrls(text);
    const phones = extractPhones(text);
    const utr = extractUtr(text);
    const utrFormat = classifyUtrFormat(utr);
    const amount = extractAmount(text, upiParams);
    const primaryVpa = upiParams?.pa?.toLowerCase() || vpas[0] || '';
    const payeeName = upiParams?.pn || '';
    const paymentNote = upiParams?.tn || '';
    const merchantCode = upiParams?.mc || '';
    const direction = detectDirection(text, upiParams);
    const bank = detectBank(text, primaryVpa) || (inputType === 'utr' ? 'UPI / IMPS Network' : '');

    // Duplicate UTR check against existing transactions
    const duplicateMatches = utr
      ? (state.transactions || []).filter((t) => String(t.utr || '').toUpperCase() === utr.toUpperCase())
      : [];

    // Also check if VPA appeared in previously flagged/reported cases
    const flaggedVpaMatches = primaryVpa
      ? (state.transactions || []).filter(
          (t) => t.vpa && t.vpa.toLowerCase() === primaryVpa && (t.riskLevel === 'high' || t.status === 'Flagged' || t.status === 'Reported')
        )
      : [];

    // Risk scoring
    let score = 0;
    const signals = [];
    const categoryVotes = {};

    const addSignal = (label, severity, points, categoryHint) => {
      score += points;
      signals.push({ label, severity, points });
      if (categoryHint) {
        categoryVotes[categoryHint] = (categoryVotes[categoryHint] || 0) + Math.max(points, 10);
      }
    };

    const haystack = `${text} ${paymentNote} ${payeeName} ${primaryVpa}`.toLowerCase();

    // 1. Watchlist match
    for (const item of state.watchlist || []) {
      const needle = String(item.value || '').trim().toLowerCase();
      if (!needle) continue;
      if (haystack.includes(needle)) {
        addSignal(
          `Watchlist match: ${item.value}${item.reason ? ` (${item.reason})` : ''}`,
          'high',
          50,
          'UPI Scam / Phishing'
        );
      }
    }

    // 2. Duplicate UTR
    if (duplicateMatches.length > 0) {
      addSignal(
        `Duplicate UTR found in ${duplicateMatches.map((d) => d.id).join(', ')}`,
        'high',
        45,
        'Duplicate / Replay UTR'
      );
    }

    // 3. Previously flagged VPA
    if (flaggedVpaMatches.length > 0 && duplicateMatches.length === 0) {
      addSignal(
        `UPI ID ${primaryVpa} was flagged in ${flaggedVpaMatches.length} prior case(s)`,
        'high',
        35,
        flaggedVpaMatches[0].category || 'UPI Scam / Phishing'
      );
    }

    // 4. Custom & default keyword rules
    const matchedKeywords = new Set();
    for (const rule of state.rules || []) {
      const kw = String(rule.keyword || '').trim().toLowerCase();
      if (!kw || matchedKeywords.has(kw)) continue;
      if (haystack.includes(kw)) {
        matchedKeywords.add(kw);
        addSignal(
          `Matched rule keyword: "${rule.keyword}"`,
          rule.weight >= 30 ? 'high' : 'medium',
          Number(rule.weight) || 20,
          rule.category || 'Suspicious'
        );
      }
    }

    // 5. URL & phishing heuristics
    for (const u of urls) {
      if (SHORTENERS.test(u)) {
        addSignal(`Shortened/masked URL detected: ${u}`, 'medium', 22, 'UPI Scam / Phishing');
      }
      if (SUSPICIOUS_TLDS.test(u)) {
        addSignal(`High-risk domain TLD detected: ${u}`, 'high', 30, 'UPI Scam / Phishing');
      }
      if (/^http:\/\//i.test(u)) {
        addSignal(`Insecure HTTP (non-HTTPS) link: ${u}`, 'medium', 12, 'Suspicious');
      }
      if (/^https?:\/\/\d{1,3}(\.\d{1,3}){3}/i.test(u)) {
        addSignal(`Raw IP address URL (common phishing pattern): ${u}`, 'high', 35, 'UPI Scam / Phishing');
      }
    }

    // 6. UPI link specific checks
    if (upiParams) {
      if (/refund|cashback|reward|prize|kyc|block|verify|unlock|chargeback/i.test(`${payeeName} ${paymentNote} ${primaryVpa}`)) {
        addSignal('UPI link claims refund/KYC/reward — scams abuse collect links this way', 'high', 28, 'Fake Refund');
      }
      if (!merchantCode && Number(amount) >= 2000) {
        addSignal('No merchant code (mc) present on a high-value UPI payment link', 'info', 10);
      }
      if (upiParams._action === 'collect') {
        addSignal('UPI Collect request — approving deducts money from your account', 'medium', 20, 'Fake Refund');
      }
      if (payeeName && /(sbi|hdfc|icici|axis|rbi|npci|phonepe|paytm|gpay|support|helpdesk|customer\s*care)/i.test(payeeName) && !merchantCode) {
        addSignal(`Payee display name "${payeeName}" impersonates a bank/app without verified merchant code`, 'high', 32, 'KYC / Bank Impersonation');
      }
    }

    // 7. UTR-only notice
    if (inputType === 'utr') {
      if (!utr) {
        addSignal('Input does not match a valid 12–22 character UTR / RRN format', 'medium', 25, 'Pending Verification');
      } else if (duplicateMatches.length === 0) {
        addSignal(`UTR format valid (${utrFormat}). Public bank lookup unavailable — cross-verify in bank app.`, 'info', 15, 'Pending Verification');
      }
    }

    // 8. Positive / safe signals
    if (score === 0 && inputType === 'message' && /\b(a\/c|acct|account)\s*(?:xx|\*+)?\d{3,6}/i.test(text) && !urls.length) {
      addSignal('Matches standard bank transaction SMS format with no links or urgency cues', 'low', 0);
    }
    if (/\b(swiggy|zomato|amazon|flipkart|bigbasket|uber|ola|irctc|airtel|jio)\b/i.test(text) && urls.length === 0 && !/refund|kyc|pin|otp|anydesk/i.test(haystack)) {
      addSignal('Recognized merchant reference with no scam indicators', 'low', -15);
    }

    // 9. High amount note
    if (amount && amount >= 25000 && score >= 20) {
      addSignal(`Elevated financial exposure (${global.ScamGuardData.formatINR(amount)})`, 'medium', 10);
    }

    // Clamp 0..100
    score = Math.max(0, Math.min(100, Math.round(score)));

    let riskLevel = 'low';
    if (score >= 65) riskLevel = 'high';
    else if (score >= 30) riskLevel = 'medium';

    // Determine primary category
    let category = 'Legit Payment';
    const voteEntries = Object.entries(categoryVotes).sort((a, b) => b[1] - a[1]);
    if (duplicateMatches.length > 0 && score >= 45) {
      category = 'Duplicate / Replay UTR';
    } else if (voteEntries.length > 0 && score >= 30) {
      category = voteEntries[0][0];
    } else if (score >= 30) {
      category = 'Suspicious';
    } else if (inputType === 'utr') {
      category = 'Pending Verification';
    } else if (score < 15 && direction !== 'Unknown') {
      category = 'Legit Payment';
    } else if (score < 30 && !utr && !primaryVpa) {
      category = 'Pending Verification';
    }

    if (signals.length === 0) {
      signals.push({
        label: 'No suspicious keywords, phishing URLs, or watchlist hits found',
        severity: 'low',
        points: 0
      });
    }

    return {
      inputType,
      rawInput: text,
      utr,
      utrFormat,
      vpa: primaryVpa,
      allVpas: vpas,
      emails,
      payeeName,
      paymentNote,
      merchantCode,
      upiParams,
      amount,
      direction,
      bank,
      phones,
      urls,
      duplicateMatches: duplicateMatches.map((d) => ({ id: d.id, createdAt: d.createdAt, status: d.status, category: d.category })),
      riskScore: score,
      riskLevel,
      category,
      signals
    };
  }

  global.ScamGuardParser = {
    detectInputType,
    classifyUtrFormat,
    parseUpiParams,
    analyzeInput
  };
})(window);
