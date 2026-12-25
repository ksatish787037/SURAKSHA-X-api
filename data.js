/* SURAKSHA-X — Shared config, seed sample data, and utility helpers */
(function (global) {
  "use strict";

  const STORAGE_KEY = "scamguard_dashboard_state_v1";

  const CATEGORIES = [
    { id: "UPI Scam / Phishing", color: "#dc2626", tone: "danger" },
    { id: "Fake Refund", color: "#ea580c", tone: "danger" },
    { id: "KYC / Bank Impersonation", color: "#b91c1c", tone: "danger" },
    { id: "Loan / Job / Task Scam", color: "#d97706", tone: "warning" },
    { id: "Duplicate / Replay UTR", color: "#7c3aed", tone: "danger" },
    { id: "Suspicious", color: "#eab308", tone: "warning" },
    { id: "Pending Verification", color: "#0284c7", tone: "info" },
    { id: "Legit Payment", color: "#059669", tone: "success" },
  ];

  const DEFAULT_WATCHLIST = [
    {
      id: "w1",
      value: "refund.helpdesk@ybl",
      reason: "Reported fake cashback/refund collect scam",
    },
    {
      id: "w2",
      value: "kyc.update99@oksbi",
      reason: "Impersonates SBI KYC verification desk",
    },
    {
      id: "w3",
      value: "taskreward.in@paytm",
      reason: "Telegram prepaid task scam receiver",
    },
    {
      id: "w4",
      value: "kyc-sbi-verify.xyz",
      reason: "Phishing domain for bank login theft",
    },
    {
      id: "w5",
      value: "instantloan-fast.top",
      reason: "Fraudulent instant loan APK distributor",
    },
  ];

  const DEFAULT_RULES = [
    {
      id: "r1",
      keyword: "enter upi pin to receive",
      category: "Fake Refund",
      weight: 40,
    },
    {
      id: "r2",
      keyword: "anydesk",
      category: "KYC / Bank Impersonation",
      weight: 45,
    },
    {
      id: "r3",
      keyword: "teamviewer",
      category: "KYC / Bank Impersonation",
      weight: 45,
    },
    {
      id: "r4",
      keyword: "rustdesk",
      category: "KYC / Bank Impersonation",
      weight: 45,
    },
    {
      id: "r5",
      keyword: "quicksupport",
      category: "KYC / Bank Impersonation",
      weight: 40,
    },
    {
      id: "r6",
      keyword: "kyc expired",
      category: "KYC / Bank Impersonation",
      weight: 30,
    },
    {
      id: "r7",
      keyword: "account will be blocked",
      category: "KYC / Bank Impersonation",
      weight: 30,
    },
    {
      id: "r8",
      keyword: "pan card update",
      category: "KYC / Bank Impersonation",
      weight: 28,
    },
    {
      id: "r9",
      keyword: "electricity bill unpaid",
      category: "KYC / Bank Impersonation",
      weight: 30,
    },
    {
      id: "r10",
      keyword: "digital arrest",
      category: "KYC / Bank Impersonation",
      weight: 45,
    },
    {
      id: "r11",
      keyword: "refund verify",
      category: "Fake Refund",
      weight: 35,
    },
    {
      id: "r12",
      keyword: "cashback claim",
      category: "Fake Refund",
      weight: 30,
    },
    {
      id: "r13",
      keyword: "scan qr to receive",
      category: "Fake Refund",
      weight: 40,
    },
    { id: "r14", keyword: "pin daale", category: "Fake Refund", weight: 38 },
    {
      id: "r15",
      keyword: "telegram task",
      category: "Loan / Job / Task Scam",
      weight: 35,
    },
    {
      id: "r16",
      keyword: "part time job",
      category: "Loan / Job / Task Scam",
      weight: 25,
    },
    {
      id: "r17",
      keyword: "daily income",
      category: "Loan / Job / Task Scam",
      weight: 28,
    },
    {
      id: "r18",
      keyword: "prepaid task",
      category: "Loan / Job / Task Scam",
      weight: 35,
    },
    {
      id: "r19",
      keyword: "processing fee",
      category: "Loan / Job / Task Scam",
      weight: 22,
    },
    {
      id: "r20",
      keyword: "lottery winner",
      category: "UPI Scam / Phishing",
      weight: 35,
    },
    {
      id: "r21",
      keyword: "customs parcel",
      category: "UPI Scam / Phishing",
      weight: 35,
    },
    {
      id: "r22",
      keyword: "share otp",
      category: "UPI Scam / Phishing",
      weight: 45,
    },
    { id: "r23", keyword: ".apk", category: "UPI Scam / Phishing", weight: 38 },
  ];

  const SAMPLES = {
    fake_refund: `Dear Customer, your PhonePe cashback refund of Rs.4,999 is pending. Click upi://pay?pa=refund.helpdesk@ybl&pn=Refund%20Support&am=4999&tn=Refund%20verify%20enter%20PIN to receive money immediately. Ref UTR: 435912883412. Call +91 9876543210 for urgent help.`,
    upi_link: `upi://pay?pa=kyc.update99@oksbi&pn=SBI%20KYC%20Desk&am=14999&cu=INR&tn=Urgent%20KYC%20verify`,
    kyc_scam: `ALERT! Your SBI account will be blocked today as KYC expired. Download SBI-Update.apk from http://kyc-sbi-verify.xyz or install AnyDesk and share OTP with officer on 9123456789. Txn Ref 436098112233 Rs. 25,000 debited.`,
    job_scam: `Earn Rs. 3,000-8,000 daily income from home! Simple part time job rating hotels via Telegram task. Complete prepaid task deposit of INR 5,000 to taskreward.in@paytm (UTR 435899001122) to unlock withdrawal bonus.`,
    utr_only: `435912883412`,
    legit_sms: `Rs. 1,250.00 debited from A/c XX4821 on 24-12-2026 to Swiggy (swiggy.upi@icici) via UPI. UPI Ref No 435944556677. If not done by you, call HDFC Bank 1800-202-6161.`,
  };

  function getSeedTransactions() {
    const now = Date.now();
    const hrs = (h) => new Date(now - h * 3600 * 1000).toISOString();
    return [
      {
        id: "TXN-1001",
        createdAt: hrs(2),
        inputType: "upi_link",
        rawInput:
          "upi://pay?pa=refund.helpdesk@ybl&pn=Refund%20Support&am=4999&cu=INR&tn=Refund%20verify%20enter%20PIN",
        utr: "435912883412",
        utrFormat: "12-digit UPI / IMPS RRN",
        vpa: "refund.helpdesk@ybl",
        allVpas: ["refund.helpdesk@ybl"],
        payeeName: "Refund Support",
        amount: 4999,
        direction: "Collect Request",
        bank: "PhonePe / Yes Bank (@ybl)",
        phones: ["+919876543210"],
        urls: [],
        note: "Called customer claiming cashback reversal required UPI PIN.",
        category: "Fake Refund",
        riskScore: 95,
        riskLevel: "high",
        status: "Reported",
        signals: [
          {
            label: "Watchlist match: refund.helpdesk@ybl",
            severity: "high",
            points: 50,
          },
          {
            label: 'Matched scam phrase: "refund verify"',
            severity: "high",
            points: 35,
          },
          {
            label: "Suspicious UPI collect/payment note pattern",
            severity: "medium",
            points: 15,
          },
        ],
      },
      {
        id: "TXN-1002",
        createdAt: hrs(6),
        inputType: "message",
        rawInput:
          "ALERT! Your SBI account will be blocked today as KYC expired. Visit http://kyc-sbi-verify.xyz or install AnyDesk. Rs. 25,000 debited Ref 436098112233.",
        utr: "436098112233",
        utrFormat: "12-digit UPI / IMPS RRN",
        vpa: "kyc.update99@oksbi",
        allVpas: ["kyc.update99@oksbi"],
        payeeName: "Unknown (KYC Impersonator)",
        amount: 25000,
        direction: "Debit",
        bank: "SBI",
        phones: ["+919123456789"],
        urls: ["http://kyc-sbi-verify.xyz"],
        note: "Sample SMS reported by user after suspicious link click.",
        category: "KYC / Bank Impersonation",
        riskScore: 98,
        riskLevel: "high",
        status: "Flagged",
        signals: [
          {
            label: "Watchlist domain match: kyc-sbi-verify.xyz",
            severity: "high",
            points: 50,
          },
          {
            label: 'Remote access tool mentioned: "anydesk"',
            severity: "high",
            points: 45,
          },
          {
            label: "Account block / KYC urgency lure",
            severity: "high",
            points: 30,
          },
        ],
      },
      {
        id: "TXN-1003",
        createdAt: hrs(14),
        inputType: "message",
        rawInput:
          "Simple part time job rating hotels via Telegram task. Complete prepaid task deposit of INR 5,000 to taskreward.in@paytm (UTR 435899001122).",
        utr: "435899001122",
        utrFormat: "12-digit UPI / IMPS RRN",
        vpa: "taskreward.in@paytm",
        allVpas: ["taskreward.in@paytm"],
        payeeName: "TaskReward Desk",
        amount: 5000,
        direction: "Debit",
        bank: "Paytm",
        phones: [],
        urls: [],
        note: "Initial deposit requested to unlock Telegram task withdrawal.",
        category: "Loan / Job / Task Scam",
        riskScore: 85,
        riskLevel: "high",
        status: "Reported",
        signals: [
          {
            label: "Watchlist match: taskreward.in@paytm",
            severity: "high",
            points: 50,
          },
          {
            label: 'Matched scam phrase: "telegram task"',
            severity: "high",
            points: 35,
          },
        ],
      },
      {
        id: "TXN-1004",
        createdAt: hrs(26),
        inputType: "message",
        rawInput:
          "Paid Rs. 12,500 via UPI Ref 435700112244 to merchant.store@okaxis. Waiting confirmation — payee claims not received.",
        utr: "435700112244",
        utrFormat: "12-digit UPI / IMPS RRN",
        vpa: "merchant.store@okaxis",
        allVpas: ["merchant.store@okaxis"],
        payeeName: "Merchant Store",
        amount: 12500,
        direction: "Debit",
        bank: "Axis Bank (@okaxis)",
        phones: [],
        urls: [],
        note: "Hold for bank settlement verification.",
        category: "Pending Verification",
        riskScore: 34,
        riskLevel: "medium",
        status: "Pending",
        signals: [
          {
            label: "High-value transfer above ₹10,000 with dispute note",
            severity: "medium",
            points: 20,
          },
          { label: "Unverified payee VPA", severity: "info", points: 14 },
        ],
      },
      {
        id: "TXN-1005",
        createdAt: hrs(40),
        inputType: "message",
        rawInput:
          "Rs. 1,250.00 debited from A/c XX4821 on 23-12-2026 to Swiggy (swiggy.upi@icici) via UPI. UPI Ref No 435944556677.",
        utr: "435944556677",
        utrFormat: "12-digit UPI / IMPS RRN",
        vpa: "swiggy.upi@icici",
        allVpas: ["swiggy.upi@icici"],
        payeeName: "Swiggy",
        amount: 1250,
        direction: "Debit",
        bank: "HDFC / ICICI",
        phones: [],
        urls: [],
        note: "Normal food delivery payment.",
        category: "Legit Payment",
        riskScore: 6,
        riskLevel: "low",
        status: "Safe",
        signals: [
          {
            label: "Standard bank debit SMS structure detected",
            severity: "low",
            points: -10,
          },
          {
            label: "No scam keywords, phishing links, or watchlist hits",
            severity: "low",
            points: 0,
          },
        ],
      },
      {
        id: "TXN-1006",
        createdAt: hrs(52),
        inputType: "utr",
        rawInput: "435912883412",
        utr: "435912883412",
        utrFormat: "12-digit UPI / IMPS RRN",
        vpa: "",
        allVpas: [],
        payeeName: "",
        amount: null,
        direction: "Unknown",
        bank: "UPI / IMPS Network",
        phones: [],
        urls: [],
        note: "Re-submitted screenshot with same UTR number.",
        category: "Duplicate / Replay UTR",
        riskScore: 70,
        riskLevel: "high",
        status: "Flagged",
        signals: [
          {
            label: "Duplicate UTR already exists in TXN-1001",
            severity: "high",
            points: 45,
          },
          {
            label: "UTR-only lookup has no bank account payload publicly",
            severity: "info",
            points: 25,
          },
        ],
      },
    ];
  }

  function getSeedComplaints() {
    const now = Date.now();
    const hrs = (h) => new Date(now - h * 3600 * 1000).toISOString();
    return [
      {
        id: "CMP-2026-001",
        createdAt: hrs(1.5),
        txnId: "TXN-1001",
        type: "Cyber Crime (1930)",
        priority: "Critical",
        status: "Open",
        victimName: "Sample User",
        victimContact: "+91-98XXXXXXXX",
        utr: "435912883412",
        vpa: "refund.helpdesk@ybl",
        amount: 4999,
        bank: "PhonePe / HDFC Bank",
        category: "Fake Refund",
        summary:
          "Scammer sent a fake refund UPI link asking to enter UPI PIN to claim cashback.",
      },
      {
        id: "CMP-2026-002",
        createdAt: hrs(12),
        txnId: "TXN-1003",
        type: "Bank Grievance",
        priority: "High",
        status: "Under Review",
        victimName: "Sample User",
        victimContact: "+91-97XXXXXXXX",
        utr: "435899001122",
        vpa: "taskreward.in@paytm",
        amount: 5000,
        bank: "Paytm Payments / Axis",
        category: "Loan / Job / Task Scam",
        summary:
          "Paid prepaid task fee for hotel rating job advertised on Telegram; account locked after transfer.",
      },
    ];
  }

  function getDefaultState() {
    return {
      theme: "light",
      transactions: getSeedTransactions(),
      complaints: getSeedComplaints(),
      watchlist: DEFAULT_WATCHLIST.slice(),
      rules: DEFAULT_RULES.slice(),
    };
  }

  function loadState() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return getDefaultState();
      const parsed = JSON.parse(raw);
      return {
        theme: parsed.theme === "dark" ? "dark" : "light",
        transactions: Array.isArray(parsed.transactions)
          ? parsed.transactions
          : getSeedTransactions(),
        complaints: Array.isArray(parsed.complaints)
          ? parsed.complaints
          : getSeedComplaints(),
        watchlist: Array.isArray(parsed.watchlist)
          ? parsed.watchlist
          : DEFAULT_WATCHLIST.slice(),
        rules: Array.isArray(parsed.rules)
          ? parsed.rules
          : DEFAULT_RULES.slice(),
      };
    } catch {
      return getDefaultState();
    }
  }

  function saveState(state) {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch (err) {
      console.error("Failed to save state:", err);
    }
  }

  function escapeHTML(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatINR(value) {
    if (
      value === null ||
      value === undefined ||
      value === "" ||
      Number.isNaN(Number(value))
    ) {
      return "—";
    }
    return new Intl.NumberFormat("en-IN", {
      style: "currency",
      currency: "INR",
      maximumFractionDigits: Number(value) % 1 === 0 ? 0 : 2,
    }).format(Number(value));
  }

  function formatDate(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString("en-IN", {
      day: "2-digit",
      month: "short",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function getCategoryMeta(catId) {
    return (
      CATEGORIES.find((c) => c.id === catId) || {
        id: catId,
        color: "#64748b",
        tone: "neutral",
      }
    );
  }

  function generateId(prefix, existingList) {
    const nums = existingList
      .map((item) => {
        const m = String(item.id || "").match(/(\d+)$/);
        return m ? parseInt(m[1], 10) : 0;
      })
      .filter((n) => !Number.isNaN(n));
    const next = (nums.length ? Math.max(...nums) : 1000) + 1;
    return `${prefix}-${next}`;
  }

  global.ScamGuardData = {
    STORAGE_KEY,
    CATEGORIES,
    DEFAULT_WATCHLIST,
    DEFAULT_RULES,
    SAMPLES,
    getSeedTransactions,
    getSeedComplaints,
    getDefaultState,
    loadState,
    saveState,
    escapeHTML,
    formatINR,
    formatDate,
    getCategoryMeta,
    generateId,
  };
})(window);
