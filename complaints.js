/* ScamGuard — Structured complaint & report draft generator */
(function (global) {
  'use strict';

  function formatMoney(amt) {
    if (amt === null || amt === undefined || amt === '' || Number.isNaN(Number(amt))) return 'Not Provided';
    return global.ScamGuardData.formatINR(amt);
  }

  function getChecklist(type) {
    if (type === 'Cyber Crime (1930)') {
      return [
        'Call 1930 immediately if the transaction happened within the last 2–24 hours ("Golden Hour") to attempt fund freeze.',
        'Attach screenshots of the SMS, UPI payment receipt, WhatsApp chat, and scammer profile.',
        'Keep your Bank Statement PDF (showing the exact UTR/RRN) ready before submitting at cybercrime.gov.in.',
        'Save the 14-digit Acknowledgement Number after filing to follow up with your bank & police.'
      ];
    }
    if (type === 'Bank Grievance') {
      return [
        'Submit this draft via your bank’s official fraud helpline, branch, or nodal officer email.',
        'Block your UPI / netbanking immediately if you shared OTP, PIN, or installed AnyDesk/TeamViewer.',
        'Request a written Complaint Reference Number (SR/Ticket ID) for RBI Banking Ombudsman escalation if unresolved in 30 days.'
      ];
    }
    if (type === 'NPCI UPI Dispute') {
      return [
        'First raise the dispute inside your UPI app (PhonePe/GPay/Paytm/BHIM) under Transaction History → Report Issue.',
        'If unresolved, file on npci.org.in → What We Do → UPI → Dispute Redressal Mechanism.',
        'Keep the exact 12-digit UPI RRN/UTR, date, time, and beneficiary VPA ready.'
      ];
    }
    return [
      'Use this internal report to track the suspicious sender, add the VPA/domain to Watchlist, and alert your team.',
      'If actual money was lost, escalate by creating a Cyber Crime (1930) + Bank Grievance ticket as well.'
    ];
  }

  function generateDraft(complaint, linkedTxn) {
    const generatedOn = new Date().toLocaleString('en-IN', {
      dateStyle: 'medium',
      timeStyle: 'short'
    });

    const signalsText = linkedTxn?.signals?.length
      ? linkedTxn.signals.map((s, i) => `  ${i + 1}. ${s.label} (${s.points >= 0 ? '+' : ''}${s.points} pts)`).join('\n')
      : '  - Manual entry (no automated scan attached)';

    const phones = linkedTxn?.phones?.length ? linkedTxn.phones.join(', ') : 'Not Provided';
    const urls = linkedTxn?.urls?.length ? linkedTxn.urls.join(', ') : 'Not Provided';
    const rawEvidence = linkedTxn?.rawInput || complaint.summary || 'Not Provided';

    const headerMap = {
      'Cyber Crime (1930)': 'NATIONAL CYBER CRIME REPORTING PORTAL (cybercrime.gov.in / Helpline 1930)',
      'Bank Grievance': 'FORMAL BANK FRAUD & CHARGEBACK GRIEVANCE APPLICATION',
      'NPCI UPI Dispute': 'NPCI UPI TRANSACTION DISPUTE / REDRESSAL REPORT',
      'Scam Report': 'INTERNAL SCAM & SUSPICIOUS PAYMENT INCIDENT REPORT'
    };

    const actionAskMap = {
      'Cyber Crime (1930)':
        'I request immediate registration of this cyber financial fraud complaint, lien/freeze marking on the beneficiary account/VPA, and sharing of the official Acknowledgement Number for bank coordination.',
      'Bank Grievance':
        'I request immediate logging of this unauthorized/fraudulent transaction dispute, initiation of reversal/chargeback investigation with the beneficiary bank, and confirmation of my Service Request / Ticket ID.',
      'NPCI UPI Dispute':
        'I request UPI Dispute Redressal review for the referenced RRN/UTR, verification of the receiving PSP/bank account, and appropriate action against the fraudulent VPA.',
      'Scam Report':
        'Please review this flagged indicator, add confirmed scam VPAs/domains to the organization watchlist, and advise users against interacting with this entity.'
    };

    const title = headerMap[complaint.type] || 'INCIDENT & COMPLAINT REPORT';
    const ask = actionAskMap[complaint.type] || 'Please review and take necessary action.';

    return [
      `================================================================`,
      `${title}`,
      `================================================================`,
      `Case / Ticket ID   : ${complaint.id}`,
      `Generated On       : ${generatedOn}`,
      `Priority / Status  : ${complaint.priority} / ${complaint.status}`,
      `Category           : ${complaint.category || 'Suspicious'}`,
      ``,
      `1. COMPLAINANT DETAILS`,
      `----------------------------------------------------------------`,
      `Name               : ${complaint.victimName || 'Not Provided'}`,
      `Contact            : ${complaint.victimContact || 'Not Provided'}`,
      `Bank / UPI App     : ${complaint.bank || 'Not Provided'}`,
      ``,
      `2. TRANSACTION & SUSPECT IDENTIFIERS`,
      `----------------------------------------------------------------`,
      `Amount             : ${formatMoney(complaint.amount)}`,
      `UTR / RRN / Ref    : ${complaint.utr || 'Not Provided'}`,
      `Suspect UPI ID     : ${complaint.vpa || 'Not Provided'}`,
      `Suspect Phone(s)   : ${phones}`,
      `Suspicious URL(s)  : ${urls}`,
      `Risk Score         : ${linkedTxn ? `${linkedTxn.riskScore}/100 (${linkedTxn.riskLevel.toUpperCase()})` : 'Manual Entry'}`,
      ``,
      `3. INCIDENT SUMMARY`,
      `----------------------------------------------------------------`,
      `${complaint.summary || 'Suspicious/fraudulent payment activity reported.'}`,
      ``,
      `4. DETECTED RISK INDICATORS`,
      `----------------------------------------------------------------`,
      `${signalsText}`,
      ``,
      `5. RAW EVIDENCE SNIPPET (SMS / UPI LINK / UTR)`,
      `----------------------------------------------------------------`,
      `${rawEvidence}`,
      ``,
      `6. REQUESTED ACTION`,
      `----------------------------------------------------------------`,
      `${ask}`,
      ``,
      `Disclaimer: This draft was auto-generated by SURAKSHA-X Dashboard`,
      `for reporting convenience. Please verify all amounts, dates, and`,
      `UTR numbers against your official bank statement before submitting.`,
      `================================================================`
    ].join('\n');
  }

  global.ScamGuardComplaints = {
    getChecklist,
    generateDraft
  };
})(window);
