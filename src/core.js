/*
 * Threat Model Workshop — core domain logic.
 * Shared by the browser UI and the Node test suite. Zero dependencies.
 *
 * Method: STRIDE-per-element (Microsoft's STRIDE applied per data-flow
 * diagram element type), likelihood x impact risk scoring, and a mitigation
 * catalogue mapped to OWASP ASVS-style control areas. "Mapped" means the
 * control area is aligned with ASVS chapter themes for discussion — it is
 * NOT an ASVS certification, verification, or compliance claim.
 *
 * All three system templates are fictional. Any resemblance to a real
 * product is generic architecture, not a model of a real system.
 */
(function (global) {
  'use strict';

  /* ---------------------------------------------------------------- */
  /* STRIDE catalogue                                                  */
  /* ---------------------------------------------------------------- */

  const STRIDE = {
    S: {
      name: 'Spoofing',
      property: 'Authentication',
      question: 'Can an attacker pretend to be this element or a legitimate user of it?',
      prompt: {
        actor: 'An attacker impersonates {name} (stolen credentials, session hijack, fake identity) and acts with their privileges.',
        process: 'An attacker impersonates {name} to its callers or dependencies (fake endpoint, stolen service credentials, spoofed callback).',
        store: 'An attacker impersonates a legitimate reader/writer of {name}.',
        flow: 'An attacker impersonates one end of the {name} flow and injects or receives traffic.',
      },
    },
    T: {
      name: 'Tampering',
      property: 'Integrity',
      question: 'Can data or code be modified without detection?',
      prompt: {
        actor: 'Data supplied by {name} is altered before it is trusted.',
        process: '{name} code, configuration, or in-memory data is modified (injection, parameter tampering, compromised dependency).',
        store: 'Records in {name} are modified or deleted without authorisation or detection.',
        flow: 'Data on the {name} flow is altered in transit (amounts, identifiers, instructions).',
      },
    },
    R: {
      name: 'Repudiation',
      property: 'Non-repudiation',
      question: 'Can an actor deny an action because evidence is missing or untrustworthy?',
      prompt: {
        actor: '{name} performs a sensitive action and later denies it because logs are missing, incomplete, or editable.',
        process: '{name} does not produce trustworthy audit evidence of who did what, when.',
        store: 'Changes to {name} cannot be attributed to an actor.',
        flow: 'Messages on the {name} flow cannot be proven to have been sent or received.',
      },
    },
    I: {
      name: 'Information Disclosure',
      property: 'Confidentiality',
      question: 'Can sensitive data be exposed to someone who should not see it?',
      prompt: {
        actor: 'Data belonging to {name} is exposed to other users or the public.',
        process: '{name} leaks sensitive data via responses, errors, logs, or excessive data exposure.',
        store: 'Contents of {name} are read by unauthorised parties (breach, backup exposure, over-broad access).',
        flow: 'Sensitive data on the {name} flow is intercepted or sent to the wrong party.',
      },
    },
    D: {
      name: 'Denial of Service',
      property: 'Availability',
      question: 'Can the element be made unavailable or degraded for legitimate users?',
      prompt: {
        actor: '{name} is locked out or prevented from using the system.',
        process: '{name} is flooded, crashed, or starved of resources (including expensive operations and retry storms).',
        store: '{name} is made unavailable (deletion, corruption, resource exhaustion, ransomware).',
        flow: 'The {name} flow is saturated or severed so legitimate traffic cannot pass.',
      },
    },
    E: {
      name: 'Elevation of Privilege',
      property: 'Authorisation',
      question: 'Can someone gain capabilities beyond what they were granted?',
      prompt: {
        actor: '{name} gains privileges beyond their role (e.g. customer becomes admin).',
        process: 'A flaw in {name} lets a caller execute actions or reach data beyond their authorisation (broken access control, IDOR, injection to admin).',
        store: 'Access to {name} grants broader system privilege than intended.',
        flow: 'Abusing the {name} flow grants elevated privilege.',
      },
    },
  };

  /*
   * STRIDE-per-element applicability (classic Microsoft table, simplified):
   *   actor   -> S, R
   *   process -> S, T, R, I, D, E
   *   store   -> T, I, D   (plus R where audit attribution matters — handled
   *                         by the process that writes to it)
   *   flow    -> T, I, D
   */
  const STRIDE_BY_TYPE = {
    actor: ['S', 'R'],
    process: ['S', 'T', 'R', 'I', 'D', 'E'],
    store: ['T', 'I', 'D'],
    flow: ['T', 'I', 'D'],
  };

  /* ---------------------------------------------------------------- */
  /* Mitigation catalogue — mapped to OWASP ASVS-style control areas   */
  /* ---------------------------------------------------------------- */

  const MITIGATIONS = [
    { id: 'M01', title: 'Strong authentication + MFA for sensitive roles', asvs: 'V2 Authentication', addresses: ['S', 'E'], guidance: 'Phishing-resistant MFA for admins/support; credential stuffing defences; breached-password screening.' },
    { id: 'M02', title: 'Secure session management', asvs: 'V3 Session Management', addresses: ['S'], guidance: 'Short-lived tokens, rotation on privilege change, server-side revocation, secure cookie flags.' },
    { id: 'M03', title: 'Server-side authorisation on every object & function', asvs: 'V4 Access Control', addresses: ['E', 'I', 'T'], guidance: 'Deny by default; check ownership/role per request (kills IDOR); test horizontal and vertical escalation.' },
    { id: 'M04', title: 'Input validation & parameterised queries', asvs: 'V5 Validation, Sanitization & Encoding', addresses: ['T', 'E', 'I'], guidance: 'Allow-list validation, parameterised data access, output encoding for the rendering context.' },
    { id: 'M05', title: 'Tamper-evident audit logging', asvs: 'V7 Error Handling & Logging', addresses: ['R'], guidance: 'Append-only, centralised logs with actor, action, object, timestamp; protect logs from the actors they record; alert on gaps.' },
    { id: 'M06', title: 'Encryption at rest + key management', asvs: 'V8 Data Protection', addresses: ['I', 'T'], guidance: 'Encrypt sensitive stores and backups; keys in a KMS/HSM, rotated, least-privilege access.' },
    { id: 'M07', title: 'TLS everywhere + certificate validation', asvs: 'V9 Communications', addresses: ['I', 'T', 'S'], guidance: 'TLS 1.2+ on every flow including internal and partner callbacks; HSTS; no plaintext fallback.' },
    { id: 'M08', title: 'Signed requests / message integrity', asvs: 'V9 Communications / V13 API', addresses: ['T', 'S', 'R'], guidance: 'HMAC or asymmetric signatures over payload + timestamp with replay window for webhooks and partner calls.' },
    { id: 'M09', title: 'Rate limiting, quotas & abuse controls', asvs: 'V11 Business Logic / V13 API', addresses: ['D', 'S'], guidance: 'Per-account/IP limits, expensive-operation budgets, lockout/backoff that cannot be weaponised against victims.' },
    { id: 'M10', title: 'Idempotency + transaction integrity', asvs: 'V11 Business Logic', addresses: ['T', 'R'], guidance: 'Idempotency keys on money/state-changing calls; atomic ledger entries; reconciliation jobs that flag drift.' },
    { id: 'M11', title: 'Least-privilege service identities & secrets management', asvs: 'V14 Configuration', addresses: ['S', 'E', 'I'], guidance: 'Unique identity per service, scoped permissions, secrets in a manager with rotation — never in code or images.' },
    { id: 'M12', title: 'Backups, restore drills & ransomware resilience', asvs: 'V8 Data Protection / V14 Configuration', addresses: ['D', 'T'], guidance: 'Immutable/offline backups, tested restores, RPO/RTO agreed with the business.' },
    { id: 'M13', title: 'Data minimisation & field-level access control', asvs: 'V8 Data Protection / V4 Access Control', addresses: ['I'], guidance: 'Collect/return only needed fields; mask sensitive data for support roles; retention limits.' },
    { id: 'M14', title: 'Dependency & supply-chain hygiene', asvs: 'V10 Malicious Code / V14 Configuration', addresses: ['T', 'E'], guidance: 'Pinned, scanned dependencies; signed builds; review install scripts; SBOM for releases.' },
    { id: 'M15', title: 'Safe error handling (no data leakage)', asvs: 'V7 Error Handling & Logging', addresses: ['I'], guidance: 'Generic client errors, detailed server-side logs, no stack traces or SQL in responses.' },
    { id: 'M16', title: 'File upload controls', asvs: 'V12 Files & Resources', addresses: ['T', 'E', 'D'], guidance: 'Type/size allow-lists, malware scanning, store outside web root, serve with safe content types.' },
    { id: 'M17', title: 'Fraud / anomaly monitoring & alerting', asvs: 'V11 Business Logic', addresses: ['S', 'T', 'E'], guidance: 'Velocity and anomaly checks on high-value actions; step-up verification; human review queue.' },
    { id: 'M18', title: 'Capacity, timeouts & graceful degradation', asvs: 'V13 API / V14 Configuration', addresses: ['D'], guidance: 'Timeouts, circuit breakers, queues with backpressure, load testing of peak and abuse scenarios.' },
  ];

  function mitigationsFor(strideLetter) {
    return MITIGATIONS.filter((m) => m.addresses.includes(strideLetter));
  }

  /* ---------------------------------------------------------------- */
  /* Fictional system templates                                        */
  /* ---------------------------------------------------------------- */

  const TEMPLATES = [
    {
      id: 'fintech-wallet',
      name: 'ZuriPay Wallet',
      sector: 'Fintech wallet',
      fictional: true,
      summary: 'A fictional mobile-money wallet: customers hold balances, transfer to each other, and cash out through a payment partner. Support agents can view accounts and reverse transactions.',
      assets: ['Customer funds / ledger integrity', 'Personal data (KYC)', 'Authentication credentials', 'Transaction history'],
      boundaries: [
        { id: 'b-device', label: 'Customer device (untrusted)', x: 20, y: 40, w: 210, h: 300 },
        { id: 'b-platform', label: 'ZuriPay platform (trusted)', x: 270, y: 40, w: 330, h: 380 },
        { id: 'b-partner', label: 'Payment partner (semi-trusted)', x: 640, y: 40, w: 200, h: 300 },
      ],
      elements: [
        { id: 'customer', name: 'Customer', type: 'actor', x: 70, y: 110, desc: 'Wallet holder using the mobile app.' },
        { id: 'mobile-app', name: 'Mobile App', type: 'process', x: 70, y: 260, desc: 'Android/iOS client on an untrusted device.' },
        { id: 'wallet-api', name: 'Wallet API', type: 'process', x: 360, y: 130, desc: 'Authenticates users, moves money, enforces limits.' },
        { id: 'fraud-service', name: 'Fraud Check Service', type: 'process', x: 500, y: 260, desc: 'Scores transfers, flags anomalies for review.' },
        { id: 'user-db', name: 'User & KYC Database', type: 'store', x: 360, y: 340, desc: 'Identities, credentials, KYC documents.' },
        { id: 'ledger-db', name: 'Ledger Database', type: 'store', x: 520, y: 110, desc: 'Balances and double-entry transaction records.' },
        { id: 'support-agent', name: 'Support Agent', type: 'actor', x: 360, y: 40, desc: 'Internal staff with account lookup and reversal rights.' },
        { id: 'payment-partner', name: 'Payment Partner', type: 'actor', x: 700, y: 160, desc: 'External bank/processor for cash-out and top-up.' },
      ],
      flows: [
        { id: 'f-app-api', from: 'mobile-app', to: 'wallet-api', label: 'HTTPS API calls (auth, transfer)' },
        { id: 'f-api-ledger', from: 'wallet-api', to: 'ledger-db', label: 'Debit / credit entries' },
        { id: 'f-api-userdb', from: 'wallet-api', to: 'user-db', label: 'Auth & KYC lookups' },
        { id: 'f-api-fraud', from: 'wallet-api', to: 'fraud-service', label: 'Transfer scoring request' },
        { id: 'f-api-partner', from: 'wallet-api', to: 'payment-partner', label: 'Cash-out instruction + webhook callback' },
        { id: 'f-support-api', from: 'support-agent', to: 'wallet-api', label: 'Admin console actions' },
      ],
    },
    {
      id: 'school-portal',
      name: 'BrightPath School Portal',
      sector: 'School portal',
      fictional: true,
      summary: 'A fictional school portal: students check results, parents pay fees, teachers upload grades, and an admin manages classes. Fee payments go through an external gateway.',
      assets: ['Student records & grades', 'Fee payment data', 'Staff credentials', 'Safeguarding notes'],
      boundaries: [
        { id: 'b-home', label: 'Home / internet (untrusted)', x: 20, y: 40, w: 210, h: 340 },
        { id: 'b-school', label: 'School platform (trusted)', x: 270, y: 40, w: 330, h: 380 },
        { id: 'b-gateway', label: 'Payment gateway (semi-trusted)', x: 640, y: 40, w: 200, h: 300 },
      ],
      elements: [
        { id: 'student', name: 'Student', type: 'actor', x: 70, y: 90, desc: 'Views own results and timetable.' },
        { id: 'parent', name: 'Parent', type: 'actor', x: 70, y: 220, desc: 'Views child progress, pays fees.' },
        { id: 'teacher', name: 'Teacher', type: 'actor', x: 70, y: 340, desc: 'Uploads grades and attendance.' },
        { id: 'portal-web', name: 'Portal Web App', type: 'process', x: 360, y: 160, desc: 'Server-rendered web app for all roles.' },
        { id: 'report-service', name: 'Report Card Service', type: 'process', x: 510, y: 300, desc: 'Generates PDF report cards from grade data.' },
        { id: 'records-db', name: 'Student Records DB', type: 'store', x: 360, y: 340, desc: 'Students, grades, attendance, safeguarding notes.' },
        { id: 'file-store', name: 'Document Store', type: 'store', x: 520, y: 90, desc: 'Uploaded assignments and generated PDFs.' },
        { id: 'pay-gateway', name: 'Payment Gateway', type: 'actor', x: 700, y: 170, desc: 'External card/transfer processor for fees.' },
      ],
      flows: [
        { id: 'f-student-portal', from: 'student', to: 'portal-web', label: 'Login, view results' },
        { id: 'f-parent-portal', from: 'parent', to: 'portal-web', label: 'Login, pay fees' },
        { id: 'f-teacher-portal', from: 'teacher', to: 'portal-web', label: 'Grade upload (CSV)' },
        { id: 'f-portal-records', from: 'portal-web', to: 'records-db', label: 'Read/write records' },
        { id: 'f-portal-files', from: 'portal-web', to: 'file-store', label: 'Upload/download documents' },
        { id: 'f-portal-gateway', from: 'portal-web', to: 'pay-gateway', label: 'Fee payment + webhook' },
        { id: 'f-report-records', from: 'report-service', to: 'records-db', label: 'Grade aggregation' },
      ],
    },
    {
      id: 'health-app',
      name: 'CareBridge Health App',
      sector: 'Health app',
      fictional: true,
      summary: 'A fictional telehealth app: patients book consultations and message clinicians, clinicians view records and issue prescriptions, and reminders go out by SMS.',
      assets: ['Patient health records', 'Prescriptions', 'Clinician credentials', 'Consultation messages'],
      boundaries: [
        { id: 'b-patient', label: 'Patient device (untrusted)', x: 20, y: 40, w: 210, h: 300 },
        { id: 'b-care', label: 'CareBridge platform (trusted)', x: 270, y: 40, w: 330, h: 380 },
        { id: 'b-sms', label: 'SMS provider (semi-trusted)', x: 640, y: 40, w: 200, h: 300 },
      ],
      elements: [
        { id: 'patient', name: 'Patient', type: 'actor', x: 70, y: 110, desc: 'Books visits, messages clinician, views prescriptions.' },
        { id: 'mobile-client', name: 'Patient Mobile App', type: 'process', x: 70, y: 260, desc: 'Client app holding cached health data.' },
        { id: 'care-api', name: 'Care API', type: 'process', x: 360, y: 130, desc: 'Appointments, messaging, prescription workflows.' },
        { id: 'clinician', name: 'Clinician', type: 'actor', x: 500, y: 40, desc: 'Doctor/nurse with record and prescribing access.' },
        { id: 'ehr-db', name: 'Health Records DB', type: 'store', x: 380, y: 340, desc: 'Diagnoses, notes, prescriptions, lab results.' },
        { id: 'message-store', name: 'Message Store', type: 'store', x: 530, y: 250, desc: 'Patient–clinician message history.' },
        { id: 'reminder-service', name: 'Reminder Service', type: 'process', x: 520, y: 120, desc: 'Sends appointment and medication reminders.' },
        { id: 'sms-provider', name: 'SMS Provider', type: 'actor', x: 700, y: 170, desc: 'External SMS gateway.' },
      ],
      flows: [
        { id: 'f-app-api', from: 'mobile-client', to: 'care-api', label: 'HTTPS API (book, message)' },
        { id: 'f-clinician-api', from: 'clinician', to: 'care-api', label: 'Clinician console' },
        { id: 'f-api-ehr', from: 'care-api', to: 'ehr-db', label: 'Record read/write' },
        { id: 'f-api-messages', from: 'care-api', to: 'message-store', label: 'Message persistence' },
        { id: 'f-reminder-sms', from: 'reminder-service', to: 'sms-provider', label: 'Reminder SMS content' },
        { id: 'f-api-reminder', from: 'care-api', to: 'reminder-service', label: 'Schedule reminder' },
      ],
    },
  ];

  function getTemplate(id) {
    return TEMPLATES.find((t) => t.id === id) || null;
  }

  /* ---------------------------------------------------------------- */
  /* Template validation (DFD element handling)                        */
  /* ---------------------------------------------------------------- */

  function validateTemplate(template) {
    const errors = [];
    if (!template) return ['template missing'];
    const ids = new Set();
    for (const el of template.elements || []) {
      if (ids.has(el.id)) errors.push(`duplicate element id: ${el.id}`);
      ids.add(el.id);
      if (!STRIDE_BY_TYPE[el.type]) errors.push(`unknown element type: ${el.type} (${el.id})`);
      if (typeof el.x !== 'number' || typeof el.y !== 'number') errors.push(`element ${el.id} missing layout position`);
    }
    const flowIds = new Set();
    for (const flow of template.flows || []) {
      if (flowIds.has(flow.id)) errors.push(`duplicate flow id: ${flow.id}`);
      flowIds.add(flow.id);
      if (!ids.has(flow.from)) errors.push(`flow ${flow.id} references unknown source: ${flow.from}`);
      if (!ids.has(flow.to)) errors.push(`flow ${flow.id} references unknown target: ${flow.to}`);
      if (flow.from === flow.to) errors.push(`flow ${flow.id} is a self-loop`);
    }
    for (const b of template.boundaries || []) {
      if (!(b.w > 0 && b.h > 0)) errors.push(`boundary ${b.id} has no area`);
    }
    return errors;
  }

  function elementById(template, id) {
    return (template.elements || []).find((e) => e.id === id) || null;
  }

  /* All DFD items that receive STRIDE analysis: elements + flows. */
  function dfdItems(template) {
    const items = template.elements.map((e) => ({ id: e.id, name: e.name, type: e.type, desc: e.desc }));
    for (const f of template.flows) {
      const from = elementById(template, f.from);
      const to = elementById(template, f.to);
      items.push({
        id: f.id,
        name: `${from ? from.name : f.from} → ${to ? to.name : f.to}`,
        type: 'flow',
        desc: f.label,
      });
    }
    return items;
  }

  /* ---------------------------------------------------------------- */
  /* Threat generation (STRIDE-per-element)                            */
  /* ---------------------------------------------------------------- */

  function generateThreats(template) {
    const threats = [];
    for (const item of dfdItems(template)) {
      for (const letter of STRIDE_BY_TYPE[item.type]) {
        const cat = STRIDE[letter];
        threats.push({
          id: `${template.id}:${item.id}:${letter}`,
          templateId: template.id,
          elementId: item.id,
          elementName: item.name,
          elementType: item.type,
          stride: letter,
          strideName: cat.name,
          property: cat.property,
          statement: cat.prompt[item.type].replace('{name}', item.name),
          question: cat.question,
        });
      }
    }
    return threats;
  }

  function threatsForElement(template, elementId) {
    return generateThreats(template).filter((t) => t.elementId === elementId);
  }

  /* Coverage check: every applicable STRIDE category present per item. */
  function strideCoverage(template) {
    const threats = generateThreats(template);
    const missing = [];
    for (const item of dfdItems(template)) {
      for (const letter of STRIDE_BY_TYPE[item.type]) {
        if (!threats.some((t) => t.elementId === item.id && t.stride === letter)) {
          missing.push(`${item.id}:${letter}`);
        }
      }
    }
    return { total: threats.length, missing, complete: missing.length === 0 };
  }

  /* ---------------------------------------------------------------- */
  /* Risk scoring: likelihood (1-5) x impact (1-5)                     */
  /* ---------------------------------------------------------------- */

  const LIKELIHOOD_LABELS = ['', 'Rare', 'Unlikely', 'Possible', 'Likely', 'Almost certain'];
  const IMPACT_LABELS = ['', 'Minimal', 'Minor', 'Moderate', 'Major', 'Severe'];

  function isValidScore(n) {
    return Number.isInteger(n) && n >= 1 && n <= 5;
  }

  function riskScore(likelihood, impact) {
    if (!isValidScore(likelihood) || !isValidScore(impact)) return null;
    return likelihood * impact;
  }

  function riskBand(score) {
    if (score === null || score === undefined) return 'Unassessed';
    if (score >= 15) return 'Critical';
    if (score >= 10) return 'High';
    if (score >= 5) return 'Medium';
    if (score >= 1) return 'Low';
    return 'Unassessed';
  }

  const BAND_ORDER = ['Critical', 'High', 'Medium', 'Low', 'Unassessed'];

  function assessThreat(threat, assessment) {
    const a = assessment || {};
    const inherent = riskScore(a.likelihood, a.impact);
    const residual = riskScore(a.residualLikelihood, a.residualImpact);
    const warnings = [];
    if (inherent !== null && residual !== null && residual > inherent) {
      warnings.push('Residual risk exceeds inherent risk — a mitigation should not make things worse; re-check the scores.');
    }
    if (inherent !== null && !a.mitigationId) {
      warnings.push('Assessed threat has no mitigation selected.');
    }
    if (a.mitigationId) {
      const m = MITIGATIONS.find((x) => x.id === a.mitigationId);
      if (!m) warnings.push(`Unknown mitigation id: ${a.mitigationId}`);
      else if (!m.addresses.includes(threat.stride)) {
        warnings.push(`${m.id} does not address ${threat.strideName}; pick a control that matches the threat category.`);
      }
    }
    return {
      threat,
      assessment: a,
      inherent,
      inherentBand: riskBand(inherent),
      residual,
      residualBand: riskBand(residual),
      warnings,
    };
  }

  function summarize(template, assessments) {
    const threats = generateThreats(template);
    const rows = threats.map((t) => assessThreat(t, (assessments || {})[t.id]));
    const byBand = { Critical: 0, High: 0, Medium: 0, Low: 0, Unassessed: 0 };
    const byResidualBand = { Critical: 0, High: 0, Medium: 0, Low: 0, Unassessed: 0 };
    const byStride = {};
    for (const letter of Object.keys(STRIDE)) byStride[letter] = 0;
    let assessed = 0;
    let withMitigation = 0;
    for (const row of rows) {
      byBand[row.inherentBand] += 1;
      byResidualBand[row.residualBand] += 1;
      byStride[row.threat.stride] += 1;
      if (row.inherent !== null) assessed += 1;
      if (row.assessment.mitigationId) withMitigation += 1;
    }
    const topResidual = rows
      .filter((r) => r.residual !== null)
      .sort((a, b) => b.residual - a.residual)
      .slice(0, 5);
    return {
      totalThreats: threats.length,
      assessed,
      unassessed: threats.length - assessed,
      withMitigation,
      byBand,
      byResidualBand,
      byStride,
      topResidual,
      rows,
    };
  }

  /* 5x5 matrix counts for assessed threats (inherent risk). */
  function riskMatrix(template, assessments) {
    const grid = Array.from({ length: 5 }, () => Array(5).fill(0));
    for (const t of generateThreats(template)) {
      const a = (assessments || {})[t.id];
      if (a && isValidScore(a.likelihood) && isValidScore(a.impact)) {
        grid[a.likelihood - 1][a.impact - 1] += 1;
      }
    }
    return grid;
  }

  /* ---------------------------------------------------------------- */
  /* Workshop state: blank + worked example                            */
  /* ---------------------------------------------------------------- */

  function blankState(templateId) {
    return {
      templateId,
      assessments: {},
      assumptions: '',
      openQuestions: '',
    };
  }

  /*
   * Worked example: the fintech wallet, fully assessed so a facilitator can
   * show a finished model before the room starts. Scores are illustrative
   * workshop judgements for a fictional system — not measurements.
   */
  function workedExampleState() {
    const template = getTemplate('fintech-wallet');
    const assessments = {};
    // Curated headline judgements: [likelihood, impact, residualL, residualI, mitigationId, note]
    const curated = {
      'fintech-wallet:customer:S': [4, 5, 2, 5, 'M01', 'Credential stuffing against wallet logins is the top account-takeover path; MFA + breached-password screening cuts likelihood, impact stays severe.'],
      'fintech-wallet:wallet-api:E': [3, 5, 2, 5, 'M03', 'IDOR on transfer/account endpoints would let one customer act on another\'s wallet. Per-object authorisation tests required.'],
      'fintech-wallet:ledger-db:T': [2, 5, 1, 5, 'M10', 'Ledger tampering is low-likelihood with app-only write access but catastrophic; double-entry + reconciliation is the safety net.'],
      'fintech-wallet:f-api-partner:T': [3, 4, 1, 4, 'M08', 'Forged cash-out webhooks could mark failed payouts as settled. Signed callbacks with replay window.'],
      'fintech-wallet:support-agent:E': [3, 4, 2, 3, 'M03', 'Support reversal rights are powerful; scope them, dual-approve large reversals, log everything.'],
      'fintech-wallet:user-db:I': [3, 5, 2, 4, 'M06', 'KYC database breach = identity-theft material. Encryption, minimisation, strict access.'],
      'fintech-wallet:wallet-api:D': [4, 3, 2, 3, 'M09', 'Transfer endpoint abuse / retry storms at payday peaks. Rate limits + idempotency.'],
      'fintech-wallet:mobile-app:T': [4, 3, 3, 2, 'M04', 'Client is untrusted: amounts/limits re-validated server-side, never trust app-supplied balances.'],
    };
    const baseline = { S: [3, 4], T: [3, 4], R: [3, 3], I: [3, 4], D: [3, 3], E: [2, 5] };
    for (const threat of generateThreats(template)) {
      const hit = curated[threat.id];
      if (hit) {
        assessments[threat.id] = {
          likelihood: hit[0], impact: hit[1],
          residualLikelihood: hit[2], residualImpact: hit[3],
          mitigationId: hit[4], status: 'Mitigation planned', notes: hit[5],
        };
      } else {
        const [l, i] = baseline[threat.stride];
        const mitigation = mitigationsFor(threat.stride)[0];
        assessments[threat.id] = {
          likelihood: l, impact: i,
          residualLikelihood: Math.max(1, l - 1), residualImpact: i,
          mitigationId: mitigation ? mitigation.id : '',
          status: 'Mitigation planned', notes: '',
        };
      }
    }
    return {
      templateId: 'fintech-wallet',
      assessments,
      assumptions: [
        'Customers use personal Android/iOS devices; device compromise is out of scope for this model.',
        'The payment partner supports signed webhooks and TLS 1.2+.',
        'Support agents are employees on managed laptops with MFA.',
        'Balances are stored value; regulatory safeguarding is handled outside this workshop.',
      ].join('\n'),
      openQuestions: [
        'What are the daily transfer limits per KYC tier, and who approves limit changes?',
        'How long are audit logs retained, and who can read them?',
        'What is the fraud team\'s review SLA for flagged transfers?',
        'Does the partner support idempotency keys on cash-out, or must we reconcile by reference?',
      ].join('\n'),
    };
  }

  /* ---------------------------------------------------------------- */
  /* Markdown report export                                            */
  /* ---------------------------------------------------------------- */

  function esc(text) {
    return String(text === null || text === undefined ? '' : text).replace(/\|/g, '\\|').replace(/\n/g, ' ');
  }

  function buildReport(state, generatedAt) {
    const template = getTemplate(state.templateId);
    if (!template) throw new Error(`Unknown template: ${state.templateId}`);
    const summary = summarize(template, state.assessments);
    const date = generatedAt || new Date().toISOString().slice(0, 10);
    const lines = [];
    lines.push(`# Threat Model — ${template.name} (${template.sector})`);
    lines.push('');
    lines.push(`> **Fictional system.** ${template.name} is an invented template for a threat-modelling workshop. This report models a generic architecture, not a real product, and its scores are workshop judgements, not measurements.`);
    lines.push('');
    lines.push(`- **Generated:** ${date}`);
    lines.push(`- **Method:** STRIDE-per-element over a data-flow diagram; risk = likelihood (1–5) × impact (1–5); mitigations mapped to OWASP ASVS-style control areas (mapped for discussion, not certified or verified).`);
    lines.push(`- **Coverage:** ${summary.assessed}/${summary.totalThreats} generated threats assessed; ${summary.withMitigation} with a mitigation selected.`);
    lines.push('');
    lines.push('## System summary');
    lines.push('');
    lines.push(template.summary);
    lines.push('');
    lines.push('**Assets to protect:**');
    for (const asset of template.assets) lines.push(`- ${asset}`);
    lines.push('');
    lines.push('## Data-flow diagram elements');
    lines.push('');
    lines.push('| Element | Type | Description |');
    lines.push('|---|---|---|');
    for (const item of dfdItems(template)) {
      lines.push(`| ${esc(item.name)} | ${item.type} | ${esc(item.desc)} |`);
    }
    lines.push('');
    lines.push('**Trust boundaries:**');
    for (const b of template.boundaries) lines.push(`- ${b.label}`);
    lines.push('');
    lines.push('## Risk summary');
    lines.push('');
    lines.push('| Band | Inherent | Residual (after mitigation) |');
    lines.push('|---|---|---|');
    for (const band of BAND_ORDER) {
      lines.push(`| ${band} | ${summary.byBand[band]} | ${summary.byResidualBand[band]} |`);
    }
    lines.push('');
    lines.push('Bands: Critical 15–25 · High 10–14 · Medium 5–9 · Low 1–4.');
    lines.push('');
    if (summary.topResidual.length) {
      lines.push('### Highest residual risks');
      lines.push('');
      for (const row of summary.topResidual) {
        lines.push(`- **${row.residual} (${row.residualBand})** — ${row.threat.elementName}: ${row.threat.strideName}. ${esc(row.threat.statement)}`);
      }
      lines.push('');
    }
    lines.push('## Threat register');
    lines.push('');
    lines.push('| Element | STRIDE | Threat | L×I | Inherent | Mitigation (ASVS-mapped) | Residual | Status | Notes |');
    lines.push('|---|---|---|---|---|---|---|---|---|');
    const sorted = summary.rows.slice().sort((a, b) => (b.inherent || 0) - (a.inherent || 0));
    for (const row of sorted) {
      const a = row.assessment;
      const m = MITIGATIONS.find((x) => x.id === a.mitigationId);
      const li = row.inherent === null ? '—' : `${a.likelihood}×${a.impact}`;
      const inherent = row.inherent === null ? 'Unassessed' : `${row.inherent} (${row.inherentBand})`;
      const residual = row.residual === null ? '—' : `${row.residual} (${row.residualBand})`;
      const mitigation = m ? `${m.id} ${m.title} [${m.asvs}]` : '—';
      lines.push(`| ${esc(row.threat.elementName)} | ${row.threat.stride} — ${row.threat.strideName} | ${esc(row.threat.statement)} | ${li} | ${inherent} | ${esc(mitigation)} | ${residual} | ${esc(a.status || 'Open')} | ${esc(a.notes || '')} |`);
    }
    lines.push('');
    lines.push('## Assumptions');
    lines.push('');
    lines.push(state.assumptions && state.assumptions.trim()
      ? state.assumptions.split('\n').map((s) => `- ${s}`).join('\n')
      : '- _None recorded. A threat model without stated assumptions is hiding its scope — record them._');
    lines.push('');
    lines.push('## Open questions');
    lines.push('');
    lines.push(state.openQuestions && state.openQuestions.trim()
      ? state.openQuestions.split('\n').map((s) => `- ${s}`).join('\n')
      : '- _None recorded. Unanswered questions become unexamined risk — capture them in the room._');
    lines.push('');
    lines.push('## Method notes & limits');
    lines.push('');
    lines.push('- STRIDE-per-element guarantees systematic coverage of the diagram, not completeness of imagination: business-logic abuse, insider misuse, and supply-chain compromise need attack trees / abuse cases alongside it.');
    lines.push('- Likelihood × impact is an ordinal prioritisation aid, not a probability or expected-loss calculation.');
    lines.push('- Mitigations are mapped to OWASP ASVS-style control areas for discussion. Mapping is not certification, verification, or a compliance claim.');
    lines.push('- Residual risk assumes mitigations are implemented and tested; an unimplemented mitigation reduces nothing.');
    lines.push('');
    lines.push('---');
    lines.push('');
    lines.push('_Produced with the Threat Model Workshop lab by Ayomide Titus Alonge (Ibadan, Nigeria). Lab project — fictional templates, honest labels._');
    lines.push('');
    return lines.join('\n');
  }

  const api = {
    STRIDE,
    STRIDE_BY_TYPE,
    MITIGATIONS,
    TEMPLATES,
    LIKELIHOOD_LABELS,
    IMPACT_LABELS,
    BAND_ORDER,
    getTemplate,
    validateTemplate,
    elementById,
    dfdItems,
    generateThreats,
    threatsForElement,
    strideCoverage,
    mitigationsFor,
    isValidScore,
    riskScore,
    riskBand,
    assessThreat,
    summarize,
    riskMatrix,
    blankState,
    workedExampleState,
    buildReport,
  };

  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.ThreatCore = api;
})(typeof window !== 'undefined' ? window : globalThis);
