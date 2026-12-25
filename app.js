/* SURAKSHA-X — Main dashboard UI controller */
(function () {
  'use strict';

  const D = window.ScamGuardData;
  const P = window.ScamGuardParser;
  const I = window.ScamGuardIntegrations;
  const C = window.ScamGuardComplaints;
  const esc = D.escapeHTML;

  let state = D.loadState();
  let apiConfig = I.loadConfig();
  let dbConnected = false;
  let dbType = '';
  let currentView = 'overview';
  let analyzerMode = 'auto';
  let lastAnalysis = null;
  let pendingImport = null;
  let activeDraftComplaint = null;

  const VIEW_META = {
    overview: ['Overview', 'Detect scams, extract UTR/UPI details & generate complaint drafts'],
    analyzer: ['Smart Analyzer', 'Paste any SMS, UPI payment link, or UTR number to inspect & score risk'],
    transactions: ['Transactions', 'Filter, search, review & export all analyzed payment records'],
    complaints: ['Complaints & Reports', 'Manage scam tickets and copy ready-to-submit portal drafts'],
    watchlist: ['Watchlist & Rules', 'Customize flagged UPI IDs, phishing domains & keyword rules'],
    integrations: ['AI & Real Data', 'Connect Gemini AI, live URL threat-intel APIs, and import real CSV/JSON datasets']
  };

  /* ---------------- Helpers ---------------- */
  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function toast(msg) {
    const container = $('#toastContainer');
    const el = document.createElement('div');
    el.className = 'toast';
    el.textContent = msg;
    container.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transition = 'opacity 0.25s ease';
      setTimeout(() => el.remove(), 260);
    }, 2800);
  }

  function persist() {
    D.saveState(state);
    updateNavBadges();
  }

  function copyText(text, successMsg) {
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(
        () => toast(successMsg || 'Copied to clipboard'),
        () => fallbackCopy(text, successMsg)
      );
    } else {
      fallbackCopy(text, successMsg);
    }
  }

  function fallbackCopy(text, successMsg) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
      toast(successMsg || 'Copied to clipboard');
    } catch {
      toast('Could not copy automatically — please select and copy.');
    }
    ta.remove();
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function inputTypeLabel(type) {
    if (type === 'upi_link') return 'UPI Link';
    if (type === 'utr') return 'UTR Only';
    return 'SMS / Msg';
  }

  function riskBadgeHTML(level, score) {
    const cls = level === 'high' ? 'pill-danger' : level === 'medium' ? 'pill-warning' : 'pill-success';
    const label = level === 'high' ? 'High' : level === 'medium' ? 'Medium' : 'Low';
    return `<span class="pill ${cls}">${label} · ${score}</span>`;
  }

  function statusBadgeHTML(status) {
    const map = {
      Reported: 'pill-danger',
      Flagged: 'pill-danger',
      Critical: 'pill-danger',
      Open: 'pill-warning',
      Pending: 'pill-info',
      'Under Review': 'pill-info',
      Submitted: 'pill-primary',
      Reviewed: 'pill-primary',
      Resolved: 'pill-success',
      Safe: 'pill-success'
    };
    return `<span class="pill ${map[status] || 'pill-neutral'}">${esc(status)}</span>`;
  }

  function categoryBadgeHTML(cat) {
    const meta = D.getCategoryMeta(cat);
    return `<span class="pill pill-${meta.tone}">${esc(cat)}</span>`;
  }

  function applyTheme() {
    document.documentElement.setAttribute('data-theme', state.theme);
  }

  function updateNavBadges() {
    $('#navTxnCount').textContent = state.transactions.length;
    const openComplaints = state.complaints.filter((c) => c.status !== 'Resolved').length;
    $('#navComplaintCount').textContent = openComplaints;
    const aiReady = Boolean(apiConfig.geminiApiKey || apiConfig.proxyUrl);
    const dot = $('#navAiDot');
    if (dot) {
      dot.classList.toggle('connected', aiReady);
      dot.title = aiReady ? 'AI / Proxy connected' : 'AI not configured';
    }
  }

  function populateCategorySelects() {
    const optionsHTML = D.CATEGORIES.map((c) => `<option value="${esc(c.id)}">${esc(c.id)}</option>`).join('');
    $('#analyzerOverrideCategory').innerHTML = `<option value="">Use auto-detected category</option>${optionsHTML}`;
    $('#txnCategoryFilter').innerHTML = `<option value="all">All Categories</option>${optionsHTML}`;
    $('#cmpCategory').innerHTML = optionsHTML;
    $('#newRuleCategory').innerHTML = optionsHTML;
  }

  /* ---------------- Navigation ---------------- */
  function switchView(view) {
    currentView = view;
    $$('.nav-item').forEach((btn) => btn.classList.toggle('active', btn.dataset.view === view));
    $$('.view').forEach((sec) => sec.classList.toggle('active', sec.id === `view-${view}`));
    const [title, sub] = VIEW_META[view] || VIEW_META.overview;
    $('#pageTitle').textContent = title;
    $('#pageSubtitle').textContent = sub;

    // Close mobile sidebar
    $('#sidebar').classList.remove('open');
    $('#sidebarBackdrop').classList.remove('open');

    if (view === 'overview') renderOverview();
    if (view === 'transactions') renderTransactions();
    if (view === 'complaints') renderComplaints();
    if (view === 'watchlist') renderWatchlist();
    if (view === 'integrations') renderIntegrationsView();
  }

  /* ---------------- Overview ---------------- */
  function renderOverview() {
    const txns = state.transactions;
    const flagged = txns.filter((t) => t.riskLevel === 'high' || t.status === 'Flagged' || t.status === 'Reported');
    const amountAtRisk = flagged.reduce((sum, t) => sum + (Number(t.amount) || 0), 0);
    const openComplaints = state.complaints.filter((c) => c.status !== 'Resolved').length;
    const dupCount = txns.filter((t) => t.category === 'Duplicate / Replay UTR').length;

    $('#kpiGrid').innerHTML = `
      <div class="kpi-card">
        <div class="kpi-top">
          <span class="kpi-label">Total Analyzed</span>
          <span class="kpi-icon blue"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg></span>
        </div>
        <div class="kpi-value">${txns.length}</div>
        <div class="kpi-foot">${txns.filter((t) => t.category === 'Legit Payment').length} verified safe • ${dupCount} duplicate UTR</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-top">
          <span class="kpi-label">Flagged High-Risk</span>
          <span class="kpi-icon red"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 9v4"/><path d="M12 17h.01"/><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/></svg></span>
        </div>
        <div class="kpi-value">${flagged.length}</div>
        <div class="kpi-foot">${txns.length ? Math.round((flagged.length / txns.length) * 100) : 0}% of total scanned items</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-top">
          <span class="kpi-label">Amount at Risk</span>
          <span class="kpi-icon amber"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 3h12"/><path d="M6 8h12"/><path d="m6 13 8.5 8"/><path d="M6 13h3"/><path d="M9 13c6.667 0 6.667-10 0-10"/></svg></span>
        </div>
        <div class="kpi-value">${esc(D.formatINR(amountAtRisk))}</div>
        <div class="kpi-foot">Across flagged &amp; reported cases</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-top">
          <span class="kpi-label">Active Complaints</span>
          <span class="kpi-icon green"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg></span>
        </div>
        <div class="kpi-value">${openComplaints}</div>
        <div class="kpi-foot">${state.complaints.length} total tickets created</div>
      </div>
    `;

    renderCategoryChart(txns);
    renderRiskChart(txns);
    renderRecentTable(txns);
  }

  function renderCategoryChart(txns) {
    const counts = {};
    for (const t of txns) {
      counts[t.category] = (counts[t.category] || 0) + 1;
    }
    const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
    const total = txns.length || 1;
    const radius = 58;
    const circumference = 2 * Math.PI * radius;

    let offset = 0;
    const circles = entries.length
      ? entries
          .map(([cat, count]) => {
            const pct = count / total;
            const dash = pct * circumference;
            const color = D.getCategoryMeta(cat).color;
            const svg = `<circle cx="85" cy="85" r="${radius}" fill="none" stroke="${color}" stroke-width="22" stroke-dasharray="${dash} ${circumference}" stroke-dashoffset="${-offset}" />`;
            offset += dash;
            return svg;
          })
          .join('')
      : `<circle cx="85" cy="85" r="${radius}" fill="none" stroke="var(--surface-3)" stroke-width="22" />`;

    const legend = entries.length
      ? entries
          .map(([cat, count]) => {
            const color = D.getCategoryMeta(cat).color;
            return `
              <div class="legend-item">
                <span class="legend-left">
                  <span class="legend-dot" style="background:${color}"></span>
                  <span>${esc(cat)}</span>
                </span>
                <span class="legend-count">${count} (${Math.round((count / total) * 100)}%)</span>
              </div>
            `;
          })
          .join('')
      : `<div class="cell-sub">No transactions analyzed yet.</div>`;

    $('#categoryChart').innerHTML = `
      <svg class="donut-svg" viewBox="0 0 170 170" aria-label="Category chart">
        <g transform="rotate(-90 85 85)">${circles}</g>
        <text x="85" y="81" text-anchor="middle" fill="var(--text)" font-size="24" font-weight="700">${txns.length}</text>
        <text x="85" y="99" text-anchor="middle" fill="var(--text-soft)" font-size="11">Total Cases</text>
      </svg>
      <div class="donut-legend">${legend}</div>
    `;
  }

  function renderRiskChart(txns) {
    const groups = [
      { key: 'high', label: 'High Risk (65–100)', color: 'var(--danger)' },
      { key: 'medium', label: 'Medium Risk (30–64)', color: 'var(--warning)' },
      { key: 'low', label: 'Low Risk (0–29)', color: 'var(--success)' }
    ];
    const total = txns.length || 1;
    $('#riskChart').innerHTML = `
      <div class="risk-bars">
        ${groups
          .map((g) => {
            const items = txns.filter((t) => t.riskLevel === g.key);
            const pct = Math.round((items.length / total) * 100);
            const sum = items.reduce((s, t) => s + (Number(t.amount) || 0), 0);
            return `
              <div class="risk-bar-row">
                <div class="risk-bar-top">
                  <span>${g.label}</span>
                  <span><strong>${items.length}</strong> txns • ${esc(D.formatINR(sum))} (${pct}%)</span>
                </div>
                <div class="risk-bar-track">
                  <div class="risk-bar-fill" style="width:${txns.length ? Math.max(pct, items.length ? 4 : 0) : 0}%; background:${g.color};"></div>
                </div>
              </div>
            `;
          })
          .join('')}
      </div>
    `;
  }

  function renderRecentTable(txns) {
    const recent = [...txns].sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt)).slice(0, 6);
    if (!recent.length) {
      $('#recentTableBody').innerHTML = `<tr><td colspan="7" style="text-align:center;color:var(--text-soft);padding:26px;">No records yet — try the Quick Scan above!</td></tr>`;
      return;
    }
    $('#recentTableBody').innerHTML = recent
      .map(
        (t) => `
        <tr class="clickable" data-open-txn="${esc(t.id)}">
          <td>
            <div class="cell-main mono">${esc(t.id)}</div>
            <div class="cell-sub">${esc(D.formatDate(t.createdAt))}</div>
          </td>
          <td><span class="pill pill-neutral">${esc(inputTypeLabel(t.inputType))}</span></td>
          <td>
            <div class="cell-main mono">${esc(t.utr || '—')}</div>
            <div class="cell-sub mono">${esc(t.vpa || t.payeeName || 'No VPA extracted')}</div>
          </td>
          <td class="cell-main">${esc(D.formatINR(t.amount))}</td>
          <td>${categoryBadgeHTML(t.category)}</td>
          <td>${riskBadgeHTML(t.riskLevel, t.riskScore)}</td>
          <td>${statusBadgeHTML(t.status)}</td>
        </tr>
      `
      )
      .join('');
  }

  /* ---------------- Smart Analyzer ---------------- */
  function updateDetectedTypeBadge() {
    const val = $('#analyzerInput').value;
    const type = P.detectInputType(val, analyzerMode);
    const badge = $('#detectedTypeBadge');
    if (type === 'empty') {
      badge.textContent = 'Waiting for input';
      badge.className = 'pill pill-neutral';
    } else if (type === 'upi_link') {
      badge.textContent = 'Detected: UPI Payment Link';
      badge.className = 'pill pill-primary';
    } else if (type === 'utr') {
      badge.textContent = 'Detected: UTR / Ref Number';
      badge.className = 'pill pill-info';
    } else {
      badge.textContent = 'Detected: SMS / Message';
      badge.className = 'pill pill-info';
    }
  }

  function runAnalysis(opts) {
    const text = $('#analyzerInput').value.trim();
    if (!text) {
      toast('Pehle koi UTR, UPI link, ya message paste karo!');
      return;
    }
    const result = P.analyzeInput(text, { state, modeHint: analyzerMode });
    const overrideCat = $('#analyzerOverrideCategory').value;
    if (overrideCat) result.category = overrideCat;
    result.note = $('#analyzerNote').value.trim();
    result.aiResult = null;
    result.aiError = null;
    result.aiLoading = false;
    result.threatChecks = [];
    result.threatLoading = false;
    lastAnalysis = result;
    renderAnalysisResult(result);
    toast(`Analysis complete — Risk ${result.riskScore}/100 (${result.category})`);

    // Auto-run live URL threat-intel check if configured
    if (
      result.urls.length > 0 &&
      apiConfig.autoCheckUrls &&
      (apiConfig.safeBrowsingApiKey || apiConfig.proxyUrl)
    ) {
      runLiveThreatChecks(result);
    }

    // Auto-run AI Deep Check if requested or auto-run enabled
    const shouldRunAi =
      Boolean(opts?.forceAi) ||
      (apiConfig.autoRunAi && Boolean(apiConfig.geminiApiKey || apiConfig.proxyUrl));
    if (shouldRunAi) {
      runAiDeepCheck(result);
    }
  }

  async function runLiveThreatChecks(res) {
    if (!res || !res.urls?.length) return;
    res.threatLoading = true;
    renderAnalysisResult(res);
    try {
      const checks = await I.checkUrlsThreatIntel(res.urls, apiConfig);
      res.threatChecks = checks;
      for (const c of checks) {
        if (c.verdict === 'malicious') {
          res.signals.unshift({
            label: `${c.provider}: ${c.detail} (${c.url})`,
            severity: 'high',
            points: 60
          });
          res.riskScore = Math.max(res.riskScore, 92);
          res.riskLevel = 'high';
          if (res.category === 'Legit Payment' || res.category === 'Pending Verification') {
            res.category = 'UPI Scam / Phishing';
          }
        }
      }
    } catch (err) {
      res.threatChecks = [{ provider: 'Threat Intel', url: res.urls[0], verdict: 'error', detail: err.message }];
    } finally {
      res.threatLoading = false;
      if (lastAnalysis === res) renderAnalysisResult(res);
    }
  }

  async function runAiDeepCheck(targetRes) {
    const text = $('#analyzerInput').value.trim();
    if (!text) {
      toast('Pehle koi message, UPI link, ya UTR paste karo!');
      return;
    }
    if (!apiConfig.geminiApiKey && !apiConfig.proxyUrl) {
      toast('AI key add karne ke liye "AI & Real Data" tab kholo.');
      switchView('integrations');
      return;
    }
    const res = targetRes || (lastAnalysis && lastAnalysis.rawInput === text ? lastAnalysis : null);
    if (!res) {
      runAnalysis({ forceAi: true });
      return;
    }

    res.aiLoading = true;
    res.aiError = null;
    renderAnalysisResult(res);
    const aiBtn = $('#runAiAnalyzeBtn');
    if (aiBtn) aiBtn.disabled = true;

    try {
      const ai = await I.analyzeWithAI(text, res, apiConfig);
      res.aiResult = ai;
      // Blend AI risk with local score safely (never suppress a local high-risk watchlist/duplicate hit)
      res.riskScore = Math.max(res.riskScore, Math.round(res.riskScore * 0.4 + ai.risk_score * 0.6));
      if (ai.risk_score >= 65) res.riskLevel = 'high';
      else if (res.riskScore >= 30) res.riskLevel = 'medium';
      if (!$('#analyzerOverrideCategory').value && ai.category && res.category !== 'Duplicate / Replay UTR') {
        res.category = ai.category;
      }
      // Backfill any entity AI extracted that regex missed
      const ent = ai.extracted_entities || {};
      if (!res.utr && ent.utr) res.utr = String(ent.utr).toUpperCase();
      if (!res.vpa && ent.vpa) res.vpa = String(ent.vpa).toLowerCase();
      if (res.amount === null && ent.amount !== null && ent.amount !== undefined && !Number.isNaN(Number(ent.amount))) {
        res.amount = Number(ent.amount);
      }
      if (!res.payeeName && ent.payee_name) res.payeeName = String(ent.payee_name);
      toast(`AI Deep Check complete — ${ai.category} (${ai.risk_score}/100)`);
    } catch (err) {
      res.aiError = err.message;
      toast(`AI check failed: ${err.message}`);
    } finally {
      res.aiLoading = false;
      if (aiBtn) aiBtn.disabled = false;
      if (lastAnalysis === res) renderAnalysisResult(res);
    }
  }

  function renderAnalysisResult(res) {
    $('#analysisEmpty').classList.add('hidden');
    const body = $('#analysisResultBody');
    body.classList.remove('hidden');

    const verdictTitle =
      res.riskLevel === 'high'
        ? 'High Scam Risk — Do Not Pay / Report Immediately'
        : res.riskLevel === 'medium'
          ? 'Suspicious / Needs Manual Verification'
          : 'Low Risk — No Major Red Flags Found';

    const dupHTML = res.duplicateMatches.length
      ? `<div class="dup-banner">⚠ Duplicate UTR Alert: <code>${esc(res.utr)}</code> already exists in ${res.duplicateMatches.map((d) => `${esc(d.id)} (${esc(d.category)})`).join(', ')}.</div>`
      : '';

    const signalsHTML = res.signals
      .map(
        (s) => `
        <div class="signal-item sev-${esc(s.severity)}">
          <span>${esc(s.label)}</span>
          <span class="signal-pts">${s.points > 0 ? `+${s.points}` : s.points}</span>
        </div>
      `
      )
      .join('');

    const upiParamsHTML = res.upiParams
      ? `
        <div class="section-mini-title">Decoded UPI Link Parameters</div>
        <div class="kv-grid">
          ${Object.entries(res.upiParams)
            .filter(([k]) => !k.startsWith('_'))
            .map(
              ([k, v]) => `
              <div class="kv-item">
                <div class="kv-label">${esc(k.toUpperCase())}</div>
                <div class="kv-value mono">${esc(v)}</div>
              </div>
            `
            )
            .join('')}
        </div>
      `
      : '';

    body.innerHTML = `
      <div class="risk-header risk-${esc(res.riskLevel)}">
        <div class="score-ring">
          <span class="score-num">${res.riskScore}</span>
          <span class="score-lbl">Risk</span>
        </div>
        <div class="risk-verdict">
          <h3>${verdictTitle}</h3>
          <p>Category: <strong>${esc(res.category)}</strong> • Input: ${esc(inputTypeLabel(res.inputType))}</p>
        </div>
      </div>

      ${dupHTML}

      ${
        res.aiLoading
          ? `<div class="ai-verdict-box loading">Analyzing with AI (${esc(apiConfig.geminiModel)})... please wait.</div>`
          : res.aiError
            ? `<div class="ai-verdict-box"><div class="ai-verdict-title">AI Check Error</div><p class="ai-explanation">${esc(res.aiError)}</p></div>`
            : res.aiResult
              ? `<div class="ai-verdict-box">
                   <div class="ai-verdict-head">
                     <span class="ai-verdict-title">AI Verdict (${esc(res.aiResult.source)})</span>
                     <span class="btn-group">
                       <span class="pill ${res.aiResult.is_scam ? 'pill-danger' : 'pill-success'}">${res.aiResult.is_scam ? 'Likely Scam' : 'Looks Legit'} · ${res.aiResult.risk_score}/100</span>
                       <span class="pill pill-info">${esc(res.aiResult.confidence)} · ${esc(res.aiResult.language_detected)}</span>
                     </span>
                   </div>
                   <p class="ai-explanation">${esc(res.aiResult.explanation_hinglish)}</p>
                   ${res.aiResult.red_flags?.length ? `<ul class="ai-flags">${res.aiResult.red_flags.map((f) => `<li>${esc(f)}</li>`).join('')}</ul>` : ''}
                   ${res.aiResult.recommended_action ? `<div class="ai-action"><strong>Recommended Action:</strong> ${esc(res.aiResult.recommended_action)}</div>` : ''}
                 </div>`
              : ''
      }

      ${
        res.threatLoading
          ? `<div class="cell-sub" style="margin-bottom:10px;">Checking extracted URL(s) against live threat-intel APIs...</div>`
          : res.threatChecks?.length
            ? `<div class="section-mini-title">Live URL Threat-Intel Checks</div>
               <div class="threat-list">
                 ${res.threatChecks
                   .map(
                     (tc) => `
                     <div class="threat-row verdict-${esc(tc.verdict)}">
                       <div>
                         <strong>${esc(tc.provider)}</strong> — <span class="mono">${esc(tc.url)}</span>
                         <div class="cell-sub">${esc(tc.detail)}</div>
                       </div>
                       <span class="pill ${tc.verdict === 'malicious' ? 'pill-danger' : tc.verdict === 'clean' ? 'pill-success' : 'pill-warning'}">${esc(tc.verdict.toUpperCase())}</span>
                     </div>`
                   )
                   .join('')}
               </div>`
            : ''
      }

      <div class="section-mini-title">Extracted Transaction Info</div>
      <div class="kv-grid">
        <div class="kv-item">
          <div class="kv-label">UTR / Reference</div>
          <div class="kv-value mono">${esc(res.utr || 'Not found')}</div>
          ${res.utrFormat ? `<div class="cell-sub">${esc(res.utrFormat)}</div>` : ''}
        </div>
        <div class="kv-item">
          <div class="kv-label">Amount</div>
          <div class="kv-value">${esc(D.formatINR(res.amount))}</div>
          <div class="cell-sub">${esc(res.direction)}</div>
        </div>
        <div class="kv-item">
          <div class="kv-label">UPI ID (VPA)</div>
          <div class="kv-value mono">${esc(res.vpa || 'Not found')}</div>
        </div>
        <div class="kv-item">
          <div class="kv-label">Payee / Merchant</div>
          <div class="kv-value">${esc(res.payeeName || 'Not specified')}</div>
        </div>
        <div class="kv-item">
          <div class="kv-label">Bank / App Hint</div>
          <div class="kv-value">${esc(res.bank || 'Unknown')}</div>
        </div>
        <div class="kv-item">
          <div class="kv-label">Phone Numbers</div>
          <div class="kv-value mono">${esc(res.phones.length ? res.phones.join(', ') : 'None')}</div>
        </div>
      </div>

      ${res.urls.length ? `<div class="kv-item" style="margin-bottom:14px;"><div class="kv-label">Detected URLs</div><div class="kv-value mono">${esc(res.urls.join('\n'))}</div></div>` : ''}
      ${upiParamsHTML}

      <div class="section-mini-title">Detection Signals &amp; Score Breakdown</div>
      <div class="signals-list">${signalsHTML}</div>

      <div class="btn-group">
        <button class="btn btn-primary" id="saveAnalyzedTxnBtn">Save to Dashboard</button>
        <button class="btn btn-danger" id="createComplaintFromAnalysisBtn">Create Complaint / Report</button>
        ${res.vpa ? `<button class="btn btn-secondary" id="addAnalyzedVpaWatchBtn">Flag VPA to Watchlist</button>` : ''}
        <button class="btn btn-secondary" id="copyAnalysisSummaryBtn">Copy Summary</button>
      </div>
    `;

    $('#saveAnalyzedTxnBtn').addEventListener('click', async () => {
      const txn = await saveAnalysisAsTransaction(res);
      toast(dbConnected ? `Saved ${txn.id} to database` : `Saved locally as ${txn.id}`);
    });

    $('#createComplaintFromAnalysisBtn').addEventListener('click', async () => {
      const txn = await saveAnalysisAsTransaction(res);
      openComplaintModal(txn);
    });

    const watchBtn = $('#addAnalyzedVpaWatchBtn');
    if (watchBtn) {
      watchBtn.addEventListener('click', () => addVpaToWatchlist(res.vpa, res.category));
    }

    $('#copyAnalysisSummaryBtn').addEventListener('click', () => {
      const summary = [
        `SURAKSHA-X Analysis Summary`,
        `Risk Score: ${res.riskScore}/100 (${res.riskLevel.toUpperCase()})`,
        `Category: ${res.category}`,
        `UTR: ${res.utr || 'N/A'}`,
        `UPI ID: ${res.vpa || 'N/A'}`,
        `Amount: ${D.formatINR(res.amount)}`,
        `Phones: ${res.phones.join(', ') || 'None'}`,
        `URLs: ${res.urls.join(', ') || 'None'}`,
        `Signals: ${res.signals.map((s) => s.label).join(' | ')}`
      ].join('\n');
      copyText(summary, 'Analysis summary copied!');
    });
  }

  async function saveAnalysisAsTransaction(res) {
    const id = D.generateId('TXN', state.transactions);
    const status = res.riskLevel === 'high' ? 'Flagged' : res.riskLevel === 'medium' ? 'Pending' : 'Safe';
    const payload = {
      inputType: res.inputType,
      rawInput: res.rawInput,
      utr: res.utr,
      utrFormat: res.utrFormat,
      vpa: res.vpa,
      allVpas: res.allVpas,
      payeeName: res.payeeName,
      amount: res.amount,
      direction: res.direction,
      bank: res.bank,
      phones: res.phones,
      urls: res.urls,
      note: res.note || '',
      category: res.category,
      riskScore: res.riskScore,
      riskLevel: res.riskLevel,
      status,
      signals: res.signals,
      aiSummary: res.aiResult?.explanation_hinglish || ''
    };
    let txn = { ...payload, id, createdAt: new Date().toISOString() };
    if (apiConfig.proxyUrl) {
      try {
        const saved = await I.apiCreateTransaction(apiConfig, payload);
        if (saved && saved.id) txn = saved;
      } catch (err) {
        console.warn('Transaction DB save failed, kept locally:', err.message);
      }
    }
    state.transactions.unshift(txn);
    persist();
    return txn;
  }

  /* ---------------- Transactions Table ---------------- */
  function getFilteredTransactions() {
    const q = $('#txnSearch').value.trim().toLowerCase();
    const cat = $('#txnCategoryFilter').value;
    const risk = $('#txnRiskFilter').value;
    const type = $('#txnTypeFilter').value;
    const status = $('#txnStatusFilter').value;

    return state.transactions.filter((t) => {
      if (cat !== 'all' && t.category !== cat) return false;
      if (risk !== 'all' && t.riskLevel !== risk) return false;
      if (type !== 'all' && t.inputType !== type) return false;
      if (status !== 'all' && t.status !== status) return false;
      if (q) {
        const hay = `${t.id} ${t.utr} ${t.vpa} ${t.payeeName} ${t.bank} ${t.category} ${t.rawInput} ${(t.phones || []).join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderTransactions() {
    const list = getFilteredTransactions();
    $('#txnFilterSummary').textContent = `Showing ${list.length} of ${state.transactions.length} transactions`;

    if (!list.length) {
      $('#txnTableBody').innerHTML = `<tr><td colspan="9" style="text-align:center;color:var(--text-soft);padding:32px;">No transactions match your current filters.</td></tr>`;
      return;
    }

    $('#txnTableBody').innerHTML = list
      .map((t) => {
        const fillColor = t.riskLevel === 'high' ? 'var(--danger)' : t.riskLevel === 'medium' ? 'var(--warning)' : 'var(--success)';
        return `
          <tr class="clickable" data-open-txn="${esc(t.id)}">
            <td>
              <div class="cell-main mono">${esc(t.id)}</div>
              <div class="cell-sub">${esc(D.formatDate(t.createdAt))}</div>
            </td>
            <td><span class="pill pill-neutral">${esc(inputTypeLabel(t.inputType))}</span></td>
            <td class="mono">${esc(t.utr || '—')}</td>
            <td>
              <div class="cell-main mono">${esc(t.vpa || '—')}</div>
              <div class="cell-sub">${esc(t.payeeName || t.bank || '')}</div>
            </td>
            <td class="cell-main">${esc(D.formatINR(t.amount))}</td>
            <td>${categoryBadgeHTML(t.category)}</td>
            <td>
              <span class="risk-meter-inline">
                <span class="risk-mini-bar"><span class="risk-mini-fill" style="width:${t.riskScore}%;background:${fillColor}"></span></span>
                <span>${t.riskScore}</span>
              </span>
            </td>
            <td>${statusBadgeHTML(t.status)}</td>
            <td onclick="event.stopPropagation()">
              <div class="btn-group">
                <button class="btn btn-secondary btn-xs" data-report-txn="${esc(t.id)}">Report</button>
                <button class="btn btn-danger-soft btn-xs" data-delete-txn="${esc(t.id)}" title="Delete">×</button>
              </div>
            </td>
          </tr>
        `;
      })
      .join('');
  }

  /* ---------------- Detail Drawer ---------------- */
  function openTxnDrawer(txnId) {
    const t = state.transactions.find((x) => x.id === txnId);
    if (!t) return;
    $('#drawerTitle').textContent = `${t.id} — ${t.category}`;
    $('#drawerSubtitle').textContent = `${inputTypeLabel(t.inputType)} • Saved ${D.formatDate(t.createdAt)}`;

    const catOptions = D.CATEGORIES.map(
      (c) => `<option value="${esc(c.id)}" ${c.id === t.category ? 'selected' : ''}>${esc(c.id)}</option>`
    ).join('');

    const statusOptions = ['Flagged', 'Pending', 'Reviewed', 'Reported', 'Safe']
      .map((s) => `<option value="${s}" ${s === t.status ? 'selected' : ''}>${s}</option>`)
      .join('');

    const linkedComplaints = state.complaints.filter((c) => c.txnId === t.id || (t.utr && c.utr === t.utr));

    $('#drawerBody').innerHTML = `
      <div class="risk-header risk-${esc(t.riskLevel)}">
        <div class="score-ring">
          <span class="score-num">${t.riskScore}</span>
          <span class="score-lbl">Risk</span>
        </div>
        <div class="risk-verdict">
          <h3>${t.riskLevel.toUpperCase()} RISK</h3>
          <p>${esc(t.category)}</p>
        </div>
      </div>

      <div class="form-row-2">
        <div class="field">
          <label class="field-label">Status</label>
          <select id="drawerStatusSelect" class="select">${statusOptions}</select>
        </div>
        <div class="field">
          <label class="field-label">Category</label>
          <select id="drawerCategorySelect" class="select">${catOptions}</select>
        </div>
      </div>

      <div class="kv-grid">
        <div class="kv-item"><div class="kv-label">UTR / Ref</div><div class="kv-value mono">${esc(t.utr || '—')}</div></div>
        <div class="kv-item"><div class="kv-label">Amount</div><div class="kv-value">${esc(D.formatINR(t.amount))}</div></div>
        <div class="kv-item"><div class="kv-label">UPI ID</div><div class="kv-value mono">${esc(t.vpa || '—')}</div></div>
        <div class="kv-item"><div class="kv-label">Bank / App</div><div class="kv-value">${esc(t.bank || '—')}</div></div>
        <div class="kv-item"><div class="kv-label">Payee</div><div class="kv-value">${esc(t.payeeName || '—')}</div></div>
        <div class="kv-item"><div class="kv-label">Phones</div><div class="kv-value mono">${esc((t.phones || []).join(', ') || '—')}</div></div>
      </div>

      ${t.note ? `<div class="kv-item" style="margin-bottom:14px;"><div class="kv-label">Analyst Note</div><div class="kv-value">${esc(t.note)}</div></div>` : ''}

      <div class="section-mini-title">Risk Signals</div>
      <div class="signals-list">
        ${(t.signals || []).map((s) => `<div class="signal-item sev-${esc(s.severity)}"><span>${esc(s.label)}</span><span class="signal-pts">${s.points > 0 ? `+${s.points}` : s.points}</span></div>`).join('')}
      </div>

      <div class="section-mini-title">Raw Input Evidence</div>
      <div class="raw-evidence">${esc(t.rawInput || '')}</div>

      ${
        linkedComplaints.length
          ? `<div class="section-mini-title">Linked Complaints (${linkedComplaints.length})</div>
             <div class="signals-list">
               ${linkedComplaints
                 .map(
                   (c) => `
                   <div class="signal-item sev-info">
                     <span><strong>${esc(c.id)}</strong> — ${esc(c.type)} (${esc(c.status)})</span>
                     <button class="btn btn-secondary btn-xs" data-view-draft="${esc(c.id)}">View Draft</button>
                   </div>`
                 )
                 .join('')}
             </div>`
          : ''
      }

      <div class="btn-group" style="margin-top:18px;">
        <button class="btn btn-danger" id="drawerCreateComplaintBtn">Create Complaint / Report</button>
        ${t.vpa ? `<button class="btn btn-secondary" id="drawerWatchVpaBtn">Add VPA to Watchlist</button>` : ''}
        <button class="btn btn-secondary" id="drawerReanalyzeBtn">Open in Analyzer</button>
      </div>
    `;

    $('#drawerStatusSelect').addEventListener('change', async (e) => {
      t.status = e.target.value;
      persist();
      renderTransactions();
      renderOverview();
      if (apiConfig.proxyUrl) {
        try {
          await I.apiUpdateTransaction(apiConfig, t.id, { status: t.status });
        } catch (err) {
          toast(`Saved locally (DB sync failed: ${err.message})`);
          return;
        }
      }
      toast(`Updated ${t.id} status to ${t.status}`);
    });

    $('#drawerCategorySelect').addEventListener('change', async (e) => {
      t.category = e.target.value;
      persist();
      renderTransactions();
      renderOverview();
      $('#drawerTitle').textContent = `${t.id} — ${t.category}`;
      if (apiConfig.proxyUrl) {
        try {
          await I.apiUpdateTransaction(apiConfig, t.id, { category: t.category });
        } catch (err) {
          toast(`Saved locally (DB sync failed: ${err.message})`);
          return;
        }
      }
      toast(`Updated ${t.id} category`);
    });

    $('#drawerCreateComplaintBtn').addEventListener('click', () => {
      closeDrawer();
      openComplaintModal(t);
    });

    const wBtn = $('#drawerWatchVpaBtn');
    if (wBtn) {
      wBtn.addEventListener('click', () => addVpaToWatchlist(t.vpa, t.category));
    }

    $('#drawerReanalyzeBtn').addEventListener('click', () => {
      closeDrawer();
      switchView('analyzer');
      $('#analyzerInput').value = t.rawInput || '';
      updateDetectedTypeBadge();
      runAnalysis();
    });

    $('#drawerBody').querySelectorAll('[data-view-draft]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const cmp = state.complaints.find((x) => x.id === btn.dataset.viewDraft);
        if (cmp) openDraftModal(cmp);
      });
    });

    $('#drawerBackdrop').classList.add('open');
    $('#detailDrawer').classList.add('open');
  }

  function closeDrawer() {
    $('#drawerBackdrop').classList.remove('open');
    $('#detailDrawer').classList.remove('open');
  }

  /* ---------------- Complaints & Drafts ---------------- */
  function renderComplaints() {
    const all = state.complaints;
    const open = all.filter((c) => c.status === 'Open').length;
    const review = all.filter((c) => c.status === 'Under Review').length;
    const submitted = all.filter((c) => c.status === 'Submitted').length;
    const resolved = all.filter((c) => c.status === 'Resolved').length;

    $('#complaintStats').innerHTML = `
      <div class="kpi-card"><span class="kpi-label">Open Requests</span><div class="kpi-value">${open}</div></div>
      <div class="kpi-card"><span class="kpi-label">Under Review</span><div class="kpi-value">${review}</div></div>
      <div class="kpi-card"><span class="kpi-label">Submitted to Portal</span><div class="kpi-value">${submitted}</div></div>
      <div class="kpi-card"><span class="kpi-label">Resolved</span><div class="kpi-value">${resolved}</div></div>
    `;

    const q = $('#complaintSearch').value.trim().toLowerCase();
    const type = $('#complaintTypeFilter').value;
    const status = $('#complaintStatusFilter').value;

    const list = all.filter((c) => {
      if (type !== 'all' && c.type !== type) return false;
      if (status !== 'all' && c.status !== status) return false;
      if (q) {
        const hay = `${c.id} ${c.utr} ${c.vpa} ${c.victimName} ${c.category} ${c.summary}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (!list.length) {
      $('#complaintTableBody').innerHTML = `<tr><td colspan="8" style="text-align:center;color:var(--text-soft);padding:32px;">No complaint tickets match your filters.</td></tr>`;
      return;
    }

    $('#complaintTableBody').innerHTML = list
      .map(
        (c) => `
        <tr>
          <td>
            <div class="cell-main mono">${esc(c.id)}</div>
            <div class="cell-sub">${esc(D.formatDate(c.createdAt))}</div>
          </td>
          <td class="cell-main">${esc(c.type)}</td>
          <td>
            <div class="cell-main mono">${esc(c.utr || '—')}</div>
            <div class="cell-sub mono">${esc(c.vpa || '—')}</div>
          </td>
          <td class="cell-main">${esc(D.formatINR(c.amount))}</td>
          <td>${categoryBadgeHTML(c.category)}</td>
          <td>${statusBadgeHTML(c.priority)}</td>
          <td>
            <select class="select" style="height:30px;padding:0 8px;min-width:128px;font-size:12px;" data-cmp-status="${esc(c.id)}">
              ${['Open', 'Under Review', 'Submitted', 'Resolved']
                .map((s) => `<option value="${s}" ${c.status === s ? 'selected' : ''}>${s}</option>`)
                .join('')}
            </select>
          </td>
          <td>
            <div class="btn-group">
              <button class="btn btn-primary btn-xs" data-open-draft="${esc(c.id)}">Draft</button>
              <button class="btn btn-danger-soft btn-xs" data-delete-cmp="${esc(c.id)}" title="Delete">×</button>
            </div>
          </td>
        </tr>
      `
      )
      .join('');
  }

  function openComplaintModal(txn) {
    $('#complaintForm').reset();
    $('#cmpTxnId').value = txn ? txn.id : '';
    $('#cmpType').value = txn?.riskLevel === 'high' ? 'Cyber Crime (1930)' : 'Scam Report';
    $('#cmpPriority').value = txn?.riskLevel === 'high' ? 'Critical' : txn?.riskLevel === 'medium' ? 'High' : 'Medium';
    $('#cmpUtr').value = txn?.utr || '';
    $('#cmpVpa').value = txn?.vpa || '';
    $('#cmpAmount').value = txn?.amount ?? '';
    $('#cmpCategory').value = txn?.category || 'Suspicious';
    $('#cmpBank').value = txn?.bank || '';
    $('#cmpSummary').value = txn
      ? `${txn.category} detected (risk ${txn.riskScore}/100). ${txn.note || ''}`.trim()
      : '';
    $('#complaintModalBackdrop').classList.add('open');
  }

  function closeComplaintModal() {
    $('#complaintModalBackdrop').classList.remove('open');
  }

  function openDraftModal(complaint) {
    activeDraftComplaint = complaint;
    const linkedTxn = state.transactions.find((t) => t.id === complaint.txnId);
    const checklist = C.getChecklist(complaint.type);
    const draftText = C.generateDraft(complaint, linkedTxn);

    $('#draftModalTitle').textContent = `${complaint.id} — ${complaint.type}`;
    $('#draftModalSubtitle').textContent = `Category: ${complaint.category} • Priority: ${complaint.priority} • Status: ${complaint.status}`;
    $('#draftChecklist').innerHTML = `
      <strong>Filing Checklist (${esc(complaint.type)}):</strong>
      <ul>${checklist.map((item) => `<li>${esc(item)}</li>`).join('')}</ul>
    `;
    $('#draftTextContent').textContent = draftText;
    $('#draftModalBackdrop').classList.add('open');
  }

  function closeDraftModal() {
    $('#draftModalBackdrop').classList.remove('open');
  }

  /* ---------------- Watchlist & Rules ---------------- */
  function addVpaToWatchlist(value, reason) {
    const clean = String(value || '').trim().toLowerCase();
    if (!clean) return;
    if (state.watchlist.some((w) => w.value.toLowerCase() === clean)) {
      toast(`${clean} is already in Watchlist`);
      return;
    }
    state.watchlist.unshift({
      id: `w-${Date.now()}`,
      value: clean,
      reason: String(reason || 'Flagged manually').trim()
    });
    persist();
    if (currentView === 'watchlist') renderWatchlist();
    toast(`Added ${clean} to Watchlist`);
  }

  function renderWatchlist() {
    $('#vpaWatchlistContainer').innerHTML = state.watchlist.length
      ? state.watchlist
          .map(
            (w) => `
            <div class="watch-item">
              <div>
                <div class="watch-item-val">${esc(w.value)}</div>
                <div class="cell-sub">${esc(w.reason || 'Suspicious indicator')}</div>
              </div>
              <button class="btn btn-danger-soft btn-xs" data-remove-watch="${esc(w.id)}">Remove</button>
            </div>
          `
          )
          .join('')
      : `<div class="cell-sub" style="padding:12px;">No flagged VPAs or domains yet.</div>`;

    $('#rulesListContainer').innerHTML = state.rules.length
      ? state.rules
          .map(
            (r) => `
            <div class="watch-item">
              <div>
                <div class="watch-item-val">"${esc(r.keyword)}"</div>
                <div class="cell-sub">${esc(r.category)}</div>
              </div>
              <div class="btn-group" style="align-items:center;">
                <span class="pill pill-warning">+${Number(r.weight)} pts</span>
                <button class="btn btn-danger-soft btn-xs" data-remove-rule="${esc(r.id)}">Remove</button>
              </div>
            </div>
          `
          )
          .join('')
      : `<div class="cell-sub" style="padding:12px;">No rules configured.</div>`;
  }

  /* ---------------- Export ---------------- */
  function exportCSV() {
    const rows = state.transactions;
    const headers = ['ID', 'CreatedAt', 'InputType', 'UTR', 'VPA', 'Payee', 'AmountINR', 'Direction', 'Bank', 'Category', 'RiskScore', 'RiskLevel', 'Status', 'Phones', 'URLs', 'Note'];
    const csvEsc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const lines = [
      headers.join(','),
      ...rows.map((t) =>
        [
          t.id, t.createdAt, t.inputType, t.utr, t.vpa, t.payeeName, t.amount ?? '',
          t.direction, t.bank, t.category, t.riskScore, t.riskLevel, t.status,
          (t.phones || []).join('; '), (t.urls || []).join('; '), t.note || ''
        ]
          .map(csvEsc)
          .join(',')
      )
    ];
    downloadFile(`suraksha-x-transactions-${new Date().toISOString().slice(0, 10)}.csv`, lines.join('\n'), 'text/csv;charset=utf-8;');
    toast('Exported transactions CSV');
  }

  function exportJSON() {
    const payload = JSON.stringify({ exportedAt: new Date().toISOString(), transactions: getFilteredTransactions() }, null, 2);
    downloadFile(`suraksha-x-export-${new Date().toISOString().slice(0, 10)}.json`, payload, 'application/json');
    toast('Exported filtered transactions JSON');
  }

  /* ---------------- Event Binding ---------------- */
  function bindEvents() {
    // Nav
    $$('.nav-item').forEach((btn) => btn.addEventListener('click', () => switchView(btn.dataset.view)));
    $$('[data-goto]').forEach((btn) => btn.addEventListener('click', () => switchView(btn.dataset.goto)));

    // Mobile drawer menu
    $('#mobileMenuBtn').addEventListener('click', () => {
      $('#sidebar').classList.toggle('open');
      $('#sidebarBackdrop').classList.toggle('open');
    });
    $('#sidebarBackdrop').addEventListener('click', () => {
      $('#sidebar').classList.remove('open');
      $('#sidebarBackdrop').classList.remove('open');
    });

    // Theme
    $('#themeToggle').addEventListener('click', () => {
      state.theme = state.theme === 'dark' ? 'light' : 'dark';
      applyTheme();
      persist();
    });

    // Topbar actions
    $('#exportCsvBtn').addEventListener('click', exportCSV);
    $('#exportJsonBtn').addEventListener('click', exportJSON);
    $('#quickAnalyzeBtn').addEventListener('click', () => {
      switchView('analyzer');
      $('#analyzerInput').focus();
    });

    // Global search
    $('#globalSearchInput').addEventListener('input', (e) => {
      const val = e.target.value;
      $('#txnSearch').value = val;
      if (currentView !== 'transactions' && val.trim()) {
        switchView('transactions');
      } else if (currentView === 'transactions') {
        renderTransactions();
      }
    });

    document.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        $('#globalSearchInput').focus();
      }
      if (e.key === 'Escape') {
        closeDrawer();
        closeComplaintModal();
        closeDraftModal();
      }
    });

    // Quick scan on Overview
    const submitQuick = () => {
      const val = $('#quickInput').value.trim();
      if (!val) {
        toast('Kuch paste karo — UTR, UPI link ya SMS.');
        return;
      }
      switchView('analyzer');
      $('#analyzerInput').value = val;
      analyzerMode = 'auto';
      $$('.mode-tab').forEach((t) => t.classList.toggle('active', t.dataset.mode === 'auto'));
      updateDetectedTypeBadge();
      runAnalysis();
    };
    $('#quickScanSubmit').addEventListener('click', submitQuick);
    $('#quickInput').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') submitQuick();
    });

    // Analyzer
    $$('.mode-tab').forEach((tab) => {
      tab.addEventListener('click', () => {
        analyzerMode = tab.dataset.mode;
        $$('.mode-tab').forEach((t) => t.classList.toggle('active', t === tab));
        updateDetectedTypeBadge();
      });
    });

    $('#analyzerInput').addEventListener('input', updateDetectedTypeBadge);

    $$('.chip[data-sample]').forEach((chip) => {
      chip.addEventListener('click', () => {
        const key = chip.dataset.sample;
        $('#analyzerInput').value = D.SAMPLES[key] || '';
        analyzerMode = 'auto';
        $$('.mode-tab').forEach((t) => t.classList.toggle('active', t.dataset.mode === 'auto'));
        updateDetectedTypeBadge();
        runAnalysis();
      });
    });

    $('#runAnalyzeBtn').addEventListener('click', () => runAnalysis());
    $('#runAiAnalyzeBtn').addEventListener('click', () => runAiDeepCheck());
    $('#clearAnalyzerBtn').addEventListener('click', () => {
      $('#analyzerInput').value = '';
      $('#analyzerNote').value = '';
      $('#analyzerOverrideCategory').value = '';
      $('#analysisResultBody').classList.add('hidden');
      $('#analysisEmpty').classList.remove('hidden');
      lastAnalysis = null;
      updateDetectedTypeBadge();
    });

    // Transaction filters
    ['#txnSearch', '#txnCategoryFilter', '#txnRiskFilter', '#txnTypeFilter', '#txnStatusFilter'].forEach((sel) => {
      $(sel).addEventListener('input', renderTransactions);
      $(sel).addEventListener('change', renderTransactions);
    });
    $('#resetFiltersBtn').addEventListener('click', () => {
      $('#txnSearch').value = '';
      $('#globalSearchInput').value = '';
      $('#txnCategoryFilter').value = 'all';
      $('#txnRiskFilter').value = 'all';
      $('#txnTypeFilter').value = 'all';
      $('#txnStatusFilter').value = 'all';
      renderTransactions();
    });

    // Delegated table clicks (Recent & Transactions)
    document.addEventListener('click', (e) => {
      const reportBtn = e.target.closest('[data-report-txn]');
      if (reportBtn) {
        const txn = state.transactions.find((t) => t.id === reportBtn.dataset.reportTxn);
        if (txn) openComplaintModal(txn);
        return;
      }

      const delTxnBtn = e.target.closest('[data-delete-txn]');
      if (delTxnBtn) {
        const id = delTxnBtn.dataset.deleteTxn;
        if (apiConfig.proxyUrl) {
          I.apiDeleteTransaction(apiConfig, id).catch((err) => toast(`DB delete failed: ${err.message}`));
        }
        state.transactions = state.transactions.filter((t) => t.id !== id);
        persist();
        renderTransactions();
        renderOverview();
        toast(`Deleted ${id}`);
        return;
      }

      const openRow = e.target.closest('[data-open-txn]');
      if (openRow) {
        openTxnDrawer(openRow.dataset.openTxn);
        return;
      }

      const openDraftBtn = e.target.closest('[data-open-draft]');
      if (openDraftBtn) {
        const cmp = state.complaints.find((c) => c.id === openDraftBtn.dataset.openDraft);
        if (cmp) openDraftModal(cmp);
        return;
      }

      const delCmpBtn = e.target.closest('[data-delete-cmp]');
      if (delCmpBtn) {
        const id = delCmpBtn.dataset.deleteCmp;
        if (apiConfig.proxyUrl) {
          I.apiDeleteComplaint(apiConfig, id).catch((err) => toast(`DB delete failed: ${err.message}`));
        }
        state.complaints = state.complaints.filter((c) => c.id !== id);
        persist();
        renderComplaints();
        toast(`Deleted ${id}`);
        return;
      }

      const remWatch = e.target.closest('[data-remove-watch]');
      if (remWatch) {
        state.watchlist = state.watchlist.filter((w) => w.id !== remWatch.dataset.removeWatch);
        persist();
        renderWatchlist();
        toast('Removed from watchlist');
        return;
      }

      const remRule = e.target.closest('[data-remove-rule]');
      if (remRule) {
        state.rules = state.rules.filter((r) => r.id !== remRule.dataset.removeRule);
        persist();
        renderWatchlist();
        toast('Rule removed');
      }
    });

    // Complaint status inline change
    $('#complaintTableBody').addEventListener('change', async (e) => {
      const sel = e.target.closest('[data-cmp-status]');
      if (!sel) return;
      const cmp = state.complaints.find((c) => c.id === sel.dataset.cmpStatus);
      if (cmp) {
        cmp.status = sel.value;
        persist();
        renderComplaints();
        if (apiConfig.proxyUrl) {
          try {
            await I.apiUpdateComplaint(apiConfig, cmp.id, { status: cmp.status });
          } catch (err) {
            toast(`Updated locally (DB sync failed: ${err.message})`);
            return;
          }
        }
        toast(`${cmp.id} marked as ${cmp.status}`);
      }
    });

    // Complaint filters & modal
    ['#complaintSearch', '#complaintTypeFilter', '#complaintStatusFilter'].forEach((sel) => {
      $(sel).addEventListener('input', renderComplaints);
      $(sel).addEventListener('change', renderComplaints);
    });
    $('#newManualComplaintBtn').addEventListener('click', () => openComplaintModal(null));
    $('#closeComplaintModal').addEventListener('click', closeComplaintModal);
    $('#cancelComplaintModal').addEventListener('click', closeComplaintModal);
    $('#complaintModalBackdrop').addEventListener('click', (e) => {
      if (e.target === e.currentTarget) closeComplaintModal();
    });

    $('#complaintForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const submitBtn = $('#complaintForm').querySelector('button[type="submit"]');
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.textContent = 'Saving...';
      }

      const txnId = $('#cmpTxnId').value;
      const year = new Date().getFullYear();
      const nextNum = String(state.complaints.length + 1).padStart(4, '0');
      const payload = {
        txnId,
        type: $('#cmpType').value,
        priority: $('#cmpPriority').value,
        victimName: $('#cmpVictimName').value.trim(),
        victimContact: $('#cmpVictimContact').value.trim(),
        utr: $('#cmpUtr').value.trim().toUpperCase(),
        vpa: $('#cmpVpa').value.trim().toLowerCase(),
        amount: $('#cmpAmount').value ? parseFloat($('#cmpAmount').value) : null,
        category: $('#cmpCategory').value,
        bank: $('#cmpBank').value.trim(),
        summary: $('#cmpSummary').value.trim()
      };

      let complaint = {
        ...payload,
        id: `CMP-${year}-${nextNum}`,
        createdAt: new Date().toISOString(),
        status: 'Open'
      };
      let savedToDb = false;

      if (apiConfig.proxyUrl) {
        try {
          const serverRecord = await I.apiCreateComplaint(apiConfig, payload);
          if (serverRecord && serverRecord.id) {
            complaint = serverRecord;
            savedToDb = true;
          }
        } catch (err) {
          toast(`Backend DB offline — saved locally (${err.message})`);
        }
      }

      // Ensure unique ID locally when not coming from DB
      if (!savedToDb) {
        while (state.complaints.some((c) => c.id === complaint.id)) {
          const tail = parseInt(complaint.id.split('-').pop(), 10) + 1;
          complaint.id = `CMP-${year}-${String(tail).padStart(4, '0')}`;
        }
      }

      state.complaints.unshift(complaint);
      if (txnId) {
        const txn = state.transactions.find((t) => t.id === txnId);
        if (txn) txn.status = 'Reported';
      }
      persist();

      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = 'Create Ticket & Generate Draft';
      }

      closeComplaintModal();
      if (currentView === 'complaints') renderComplaints();
      if (currentView === 'transactions') renderTransactions();
      renderOverview();
      openDraftModal(complaint);
      toast(
        savedToDb
          ? `Registered ${complaint.id} in database (${dbType || 'server'})!`
          : `Created ${complaint.id} locally (connect backend DB to persist for all users)`
      );
    });

    // Draft modal actions
    $('#closeDraftModal').addEventListener('click', closeDraftModal);
    $('#draftModalBackdrop').addEventListener('click', (e) => {
      if (e.target === e.currentTarget) closeDraftModal();
    });
    $('#copyDraftBtn').addEventListener('click', () => copyText($('#draftTextContent').textContent, 'Complaint draft copied!'));
    $('#printDraftBtn').addEventListener('click', () => window.print());
    $('#downloadDraftBtn').addEventListener('click', () => {
      const name = activeDraftComplaint ? `${activeDraftComplaint.id}-draft.txt` : 'complaint-draft.txt';
      downloadFile(name, $('#draftTextContent').textContent, 'text/plain;charset=utf-8;');
    });

    // Drawer close
    $('#closeDrawerBtn').addEventListener('click', closeDrawer);
    $('#drawerBackdrop').addEventListener('click', closeDrawer);

    // Watchlist & Rules forms
    $('#addVpaForm').addEventListener('submit', (e) => {
      e.preventDefault();
      addVpaToWatchlist($('#newVpaInput').value, $('#newVpaReason').value);
      $('#newVpaInput').value = '';
      $('#newVpaReason').value = '';
    });

    $('#addRuleForm').addEventListener('submit', (e) => {
      e.preventDefault();
      const kw = $('#newRuleKeyword').value.trim().toLowerCase();
      if (!kw) return;
      state.rules.unshift({
        id: `r-${Date.now()}`,
        keyword: kw,
        category: $('#newRuleCategory').value,
        weight: Math.max(5, Math.min(60, parseInt($('#newRuleWeight').value, 10) || 25))
      });
      persist();
      renderWatchlist();
      $('#newRuleKeyword').value = '';
      toast(`Added keyword rule "${kw}"`);
    });

    // Data management
    $('#resetSampleDataBtn').addEventListener('click', () => {
      if (!confirm('Reset dashboard to default sample data?')) return;
      const keepTheme = state.theme;
      state = D.getDefaultState();
      state.theme = keepTheme;
      persist();
      renderOverview();
      renderWatchlist();
      toast('Reset to sample dataset');
    });

    $('#clearAllDataBtn').addEventListener('click', () => {
      if (!confirm('Clear all saved transactions and complaints from localStorage?')) return;
      state.transactions = [];
      state.complaints = [];
      persist();
      renderOverview();
      renderWatchlist();
      toast('Cleared all records');
    });

    // AI & Real Data Integration controls
    $('#cfgGeminiModel').addEventListener('change', (e) => {
      $('#cfgCustomModelWrap').classList.toggle('hidden', e.target.value !== 'custom');
    });

    $('#toggleGeminiKeyVis').addEventListener('click', () => {
      const inp = $('#cfgGeminiKey');
      const showing = inp.type === 'text';
      inp.type = showing ? 'password' : 'text';
      $('#toggleGeminiKeyVis').textContent = showing ? 'Show' : 'Hide';
    });

    $('#toggleSbKeyVis').addEventListener('click', () => {
      const inp = $('#cfgSafeBrowsingKey');
      const showing = inp.type === 'text';
      inp.type = showing ? 'password' : 'text';
      $('#toggleSbKeyVis').textContent = showing ? 'Show' : 'Hide';
    });

    $('#toggleAdminTokenVis').addEventListener('click', () => {
      const inp = $('#cfgAdminToken');
      const showing = inp.type === 'text';
      inp.type = showing ? 'password' : 'text';
      $('#toggleAdminTokenVis').textContent = showing ? 'Show' : 'Hide';
    });

    $('#testDbSyncBtn').addEventListener('click', async () => {
      readAndSaveApiConfig(true);
      const out = $('#sbTestResult');
      out.className = 'test-status';
      out.textContent = 'Connecting to backend database...';
      out.classList.remove('hidden');
      const ok = await syncFromBackend(true);
      if (ok) {
        out.className = 'test-status ok';
        out.textContent = `Database connected (${dbType})! Synced ${state.complaints.length} complaints & ${state.transactions.length} transactions.`;
      } else {
        out.className = 'test-status err';
        out.textContent = 'Could not connect to backend DB. Check Backend API URL, server status, and Admin Token (if enabled).';
      }
    });

    $('#saveApiConfigBtn').addEventListener('click', readAndSaveApiConfig);
    $('#saveThreatConfigBtn').addEventListener('click', readAndSaveApiConfig);

    $('#clearApiConfigBtn').addEventListener('click', () => {
      apiConfig = I.clearConfig();
      renderIntegrationsView();
      updateNavBadges();
      toast('Cleared saved API keys from browser');
    });

    $('#testAiBtn').addEventListener('click', async () => {
      readAndSaveApiConfig(true);
      const out = $('#aiTestResult');
      out.className = 'test-status';
      out.textContent = 'Testing AI connection...';
      out.classList.remove('hidden');
      try {
        const msg = await I.testAiConnection(apiConfig);
        out.className = 'test-status ok';
        out.textContent = msg;
      } catch (err) {
        out.className = 'test-status err';
        out.textContent = err.message;
      }
    });

    $('#testSbBtn').addEventListener('click', async () => {
      readAndSaveApiConfig(true);
      const out = $('#sbTestResult');
      out.className = 'test-status';
      out.textContent = 'Testing Google Safe Browsing v4...';
      out.classList.remove('hidden');
      try {
        const msg = await I.testSafeBrowsing(apiConfig);
        out.className = 'test-status ok';
        out.textContent = msg;
      } catch (err) {
        out.className = 'test-status err';
        out.textContent = err.message;
      }
    });

    // Sample template downloads
    $$('[data-dl-template]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const tpl = I.SAMPLE_TEMPLATES[btn.dataset.dlTemplate];
        if (!tpl) return;
        downloadFile(tpl.name, tpl.content, 'text/csv;charset=utf-8;');
        toast(`Downloaded ${tpl.name}`);
      });
    });

    // File importer (click + drag & drop)
    const dz = $('#importDropzone');
    const fileInput = $('#importFileInput');
    dz.addEventListener('click', () => fileInput.click());
    dz.addEventListener('dragover', (e) => {
      e.preventDefault();
      dz.classList.add('dragover');
    });
    dz.addEventListener('dragleave', () => dz.classList.remove('dragover'));
    dz.addEventListener('drop', (e) => {
      e.preventDefault();
      dz.classList.remove('dragover');
      const file = e.dataTransfer?.files?.[0];
      if (file) handleImportFile(file);
    });
    fileInput.addEventListener('change', (e) => {
      const file = e.target.files?.[0];
      if (file) handleImportFile(file);
      fileInput.value = '';
    });
  }

  /* ---------------- AI & Real Data View ---------------- */
  function renderIntegrationsView() {
    $('#cfgGeminiKey').value = apiConfig.geminiApiKey || '';
    const knownModels = ['gemini-helium', 'gemini-3.8-flash'];
    if (knownModels.includes(apiConfig.geminiModel)) {
      $('#cfgGeminiModel').value = apiConfig.geminiModel;
      $('#cfgCustomModelWrap').classList.add('hidden');
    } else {
      $('#cfgGeminiModel').value = 'custom';
      $('#cfgCustomModelWrap').classList.remove('hidden');
      $('#cfgCustomModel').value = apiConfig.geminiModel || '';
    }
    $('#cfgStorageMode').value = apiConfig.storageMode || 'session';
    $('#cfgAutoRunAi').checked = Boolean(apiConfig.autoRunAi);
    $('#cfgSafeBrowsingKey').value = apiConfig.safeBrowsingApiKey || '';
    $('#cfgProxyUrl').value = apiConfig.proxyUrl || '';
    $('#cfgAdminToken').value = apiConfig.adminToken || '';
    $('#cfgAutoCheckUrls').checked = apiConfig.autoCheckUrls !== false;

    const aiBadge = $('#aiConfigBadge');
    if (apiConfig.proxyUrl) {
      aiBadge.textContent = 'Using Proxy';
      aiBadge.className = 'pill pill-primary';
    } else if (apiConfig.geminiApiKey) {
      aiBadge.textContent = 'Key Saved';
      aiBadge.className = 'pill pill-success';
    } else {
      aiBadge.textContent = 'Not Connected';
      aiBadge.className = 'pill pill-neutral';
    }

    const sbBadge = $('#sbConfigBadge');
    if (apiConfig.safeBrowsingApiKey || apiConfig.proxyUrl) {
      sbBadge.textContent = 'Configured';
      sbBadge.className = 'pill pill-success';
    } else {
      sbBadge.textContent = 'Optional';
      sbBadge.className = 'pill pill-neutral';
    }
  }

  function readAndSaveApiConfig(silent) {
    const modelSel = $('#cfgGeminiModel').value;
    const model = modelSel === 'custom' ? $('#cfgCustomModel').value.trim() || 'gemini-helium' : modelSel;
    apiConfig = I.saveConfig({
      geminiApiKey: $('#cfgGeminiKey').value,
      geminiModel: model,
      storageMode: $('#cfgStorageMode').value,
      autoRunAi: $('#cfgAutoRunAi').checked,
      safeBrowsingApiKey: $('#cfgSafeBrowsingKey').value,
      proxyUrl: $('#cfgProxyUrl').value,
      adminToken: $('#cfgAdminToken').value,
      autoCheckUrls: $('#cfgAutoCheckUrls').checked
    });
    renderIntegrationsView();
    updateNavBadges();
    updateDbStatusUI();
    if (!silent) toast('API & database settings saved!');
  }

  function updateDbStatusUI() {
    const txt = $('#dbStatusText');
    const dot = $('#dbStatusDot');
    if (!txt || !dot) return;
    if (dbConnected) {
      txt.textContent = `DB Connected (${dbType === 'postgres' ? 'PostgreSQL' : 'Local File'})`;
      dot.style.background = 'var(--success)';
    } else if (apiConfig.proxyUrl) {
      txt.textContent = 'Backend DB Offline (local fallback)';
      dot.style.background = 'var(--warning)';
    } else {
      txt.textContent = 'Local-only storage (MVP)';
      dot.style.background = 'var(--success)';
    }
  }

  async function syncFromBackend(verbose) {
    if (!apiConfig.proxyUrl) {
      dbConnected = false;
      dbType = '';
      updateDbStatusUI();
      return false;
    }
    try {
      const health = await I.checkBackendHealth(apiConfig);
      dbConnected = Boolean(health.ok);
      dbType = health.dbType || 'local-file';
      updateDbStatusUI();

      // Load complaints & transactions (only succeeds if ADMIN_TOKEN is unset or valid)
      try {
        const [cmps, txns] = await Promise.all([
          I.apiListComplaints(apiConfig),
          I.apiListTransactions(apiConfig)
        ]);
        state.complaints = cmps;
        if (txns.length > 0 || !state.transactions.length) {
          state.transactions = txns;
        }
        persist();
        renderOverview();
        if (currentView === 'complaints') renderComplaints();
        if (currentView === 'transactions') renderTransactions();
      } catch (authErr) {
        if (verbose) toast(`DB connected, admin view locked: ${authErr.message}`);
      }
      return true;
    } catch {
      dbConnected = false;
      dbType = '';
      updateDbStatusUI();
      return false;
    }
  }

  function handleImportFile(file) {
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const mode = $('#importModeSelect').value;
        const parsed = I.parseImportPayload(file.name, String(reader.result || ''), mode, state);
        pendingImport = parsed;
        renderImportPreview(parsed, file.name);
      } catch (err) {
        pendingImport = null;
        const box = $('#importPreviewBox');
        box.classList.remove('hidden');
        box.innerHTML = `<div class="dup-banner" style="margin:0;">Import error: ${esc(err.message)}</div>`;
      }
    };
    reader.readAsText(file);
  }

  function renderImportPreview(parsed, filename) {
    const box = $('#importPreviewBox');
    box.classList.remove('hidden');
    const previewRowsHTML = parsed.previewRows
      .map((cols) => `<tr>${cols.map((c) => `<td>${esc(c)}</td>`).join('')}</tr>`)
      .join('');

    box.innerHTML = `
      <div class="card-head" style="margin-bottom:10px;">
        <div>
          <h3 class="card-title">${esc(parsed.label)} — ${esc(filename)}</h3>
          <p class="card-sub">${esc(parsed.summary)}</p>
        </div>
        <div class="btn-group">
          <button class="btn btn-secondary btn-xs" id="cancelImportBtn">Cancel</button>
          <button class="btn btn-primary btn-sm" id="confirmImportBtn">Import into Dashboard</button>
        </div>
      </div>
      ${
        previewRowsHTML
          ? `<div class="table-wrap"><table class="data-table"><tbody>${previewRowsHTML}</tbody></table></div>`
          : `<div class="cell-sub">No preview rows found.</div>`
      }
    `;

    $('#cancelImportBtn').addEventListener('click', () => {
      pendingImport = null;
      box.classList.add('hidden');
    });

    $('#confirmImportBtn').addEventListener('click', commitPendingImport);
  }

  function commitPendingImport() {
    if (!pendingImport) return;
    let addedTxn = 0;
    let addedWatch = 0;
    let addedCmp = 0;

    for (const t of pendingImport.transactions || []) {
      const id = D.generateId('TXN', state.transactions);
      state.transactions.unshift({
        ...t,
        id: t.id && !state.transactions.some((x) => x.id === t.id) ? t.id : id
      });
      addedTxn++;
    }

    for (const w of pendingImport.watchlist || []) {
      const val = String(w.value || '').trim().toLowerCase();
      if (!val || state.watchlist.some((x) => x.value.toLowerCase() === val)) continue;
      state.watchlist.unshift({
        id: `w-${Date.now()}-${addedWatch}`,
        value: val,
        reason: w.reason || 'Imported indicator'
      });
      addedWatch++;
    }

    for (const c of pendingImport.complaints || []) {
      if (c.id && state.complaints.some((x) => x.id === c.id)) continue;
      state.complaints.unshift(c);
      addedCmp++;
    }

    persist();
    pendingImport = null;
    $('#importPreviewBox').classList.add('hidden');
    toast(`Imported ${addedTxn} txns, ${addedWatch} watchlist items, ${addedCmp} complaints!`);
    renderOverview();
  }

  /* ---------------- Init ---------------- */
  function init() {
    applyTheme();
    populateCategorySelects();
    updateNavBadges();
    updateDbStatusUI();
    bindEvents();
    renderOverview();
    if (apiConfig.proxyUrl) {
      syncFromBackend(false);
    }
  }

  document.addEventListener('DOMContentLoaded', init);
})();
