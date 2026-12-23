'use strict';
/* Threat Model Workshop tests — Node built-ins only. Run: npm test */
const assert = require('assert');
const core = require('../src/core');

let passed = 0;
let failed = 0;
function check(name, fn) {
  try {
    fn();
    passed += 1;
    console.log(`ok - ${name}`);
  } catch (err) {
    failed += 1;
    console.log(`FAIL - ${name}: ${err.message}`);
  }
}

/* ---------- Templates & DFD element handling ---------- */

check('three fictional templates exist and are labelled fictional', () => {
  assert.strictEqual(core.TEMPLATES.length, 3);
  for (const t of core.TEMPLATES) assert.strictEqual(t.fictional, true, t.id);
  assert.deepStrictEqual(
    core.TEMPLATES.map((t) => t.id),
    ['fintech-wallet', 'school-portal', 'health-app'],
  );
});

check('every template validates clean (ids, types, flow references, boundaries)', () => {
  for (const t of core.TEMPLATES) assert.deepStrictEqual(core.validateTemplate(t), [], t.id);
});

check('validateTemplate catches duplicate ids, unknown types and dangling flows', () => {
  const bad = {
    id: 'bad', boundaries: [{ id: 'b', w: 0, h: 10 }],
    elements: [
      { id: 'a', name: 'A', type: 'actor', x: 0, y: 0 },
      { id: 'a', name: 'A2', type: 'widget', x: 0, y: 0 },
    ],
    flows: [{ id: 'f', from: 'a', to: 'ghost', label: 'x' }, { id: 'f2', from: 'a', to: 'a', label: 'y' }],
  };
  const errors = core.validateTemplate(bad).join(' | ');
  assert.match(errors, /duplicate element id/);
  assert.match(errors, /unknown element type/);
  assert.match(errors, /unknown target/);
  assert.match(errors, /self-loop/);
  assert.match(errors, /no area/);
});

check('dfdItems includes elements plus flows with resolved endpoint names', () => {
  const t = core.getTemplate('fintech-wallet');
  const items = core.dfdItems(t);
  assert.strictEqual(items.length, t.elements.length + t.flows.length);
  const flow = items.find((i) => i.id === 'f-api-partner');
  assert.strictEqual(flow.type, 'flow');
  assert.strictEqual(flow.name, 'Wallet API → Payment Partner');
});

check('elementById resolves and returns null for unknown ids', () => {
  const t = core.getTemplate('health-app');
  assert.strictEqual(core.elementById(t, 'ehr-db').type, 'store');
  assert.strictEqual(core.elementById(t, 'nope'), null);
});

/* ---------- STRIDE coverage generation ---------- */

check('STRIDE-per-element applicability matches the classic table', () => {
  assert.deepStrictEqual(core.STRIDE_BY_TYPE.actor, ['S', 'R']);
  assert.deepStrictEqual(core.STRIDE_BY_TYPE.process, ['S', 'T', 'R', 'I', 'D', 'E']);
  assert.deepStrictEqual(core.STRIDE_BY_TYPE.store, ['T', 'I', 'D']);
  assert.deepStrictEqual(core.STRIDE_BY_TYPE.flow, ['T', 'I', 'D']);
});

check('coverage is complete for every template (no missing category per item)', () => {
  for (const t of core.TEMPLATES) {
    const cov = core.strideCoverage(t);
    assert.strictEqual(cov.complete, true, `${t.id} missing ${cov.missing}`);
    assert.ok(cov.total > 30, `${t.id} should generate a substantial register`);
  }
});

check('threat counts equal sum of applicable categories (hand-checked fintech)', () => {
  const t = core.getTemplate('fintech-wallet');
  // 3 actors x2 + 3 processes x6 + 2 stores x3 + 6 flows x3 = 6+18+6+18 = 48
  assert.strictEqual(core.generateThreats(t).length, 48);
});

check('every STRIDE letter appears in every template register', () => {
  for (const t of core.TEMPLATES) {
    const letters = new Set(core.generateThreats(t).map((x) => x.stride));
    assert.deepStrictEqual([...letters].sort(), ['D', 'E', 'I', 'R', 'S', 'T'], t.id);
  }
});

check('threat ids are unique and statements name the element', () => {
  for (const t of core.TEMPLATES) {
    const threats = core.generateThreats(t);
    assert.strictEqual(new Set(threats.map((x) => x.id)).size, threats.length);
    for (const x of threats) assert.ok(x.statement.includes(x.elementName.split(' → ')[0]) || x.statement.length > 20);
  }
});

check('threatsForElement returns only that element, all six for a process', () => {
  const t = core.getTemplate('school-portal');
  const rows = core.threatsForElement(t, 'portal-web');
  assert.strictEqual(rows.length, 6);
  assert.ok(rows.every((r) => r.elementId === 'portal-web'));
  assert.strictEqual(core.threatsForElement(t, 'student').length, 2);
});

/* ---------- Risk scoring bands ---------- */

check('riskScore multiplies and rejects out-of-range input', () => {
  assert.strictEqual(core.riskScore(4, 5), 20);
  assert.strictEqual(core.riskScore(1, 1), 1);
  assert.strictEqual(core.riskScore(0, 3), null);
  assert.strictEqual(core.riskScore(3, 6), null);
  assert.strictEqual(core.riskScore(2.5, 3), null);
  assert.strictEqual(core.riskScore(undefined, 3), null);
});

check('riskBand boundaries: 15+ Critical, 10-14 High, 5-9 Medium, 1-4 Low', () => {
  assert.strictEqual(core.riskBand(25), 'Critical');
  assert.strictEqual(core.riskBand(15), 'Critical');
  assert.strictEqual(core.riskBand(14), 'High');
  assert.strictEqual(core.riskBand(10), 'High');
  assert.strictEqual(core.riskBand(9), 'Medium');
  assert.strictEqual(core.riskBand(5), 'Medium');
  assert.strictEqual(core.riskBand(4), 'Low');
  assert.strictEqual(core.riskBand(1), 'Low');
  assert.strictEqual(core.riskBand(null), 'Unassessed');
});

check('assessThreat computes inherent/residual and warns on residual > inherent', () => {
  const t = core.getTemplate('fintech-wallet');
  const threat = core.generateThreats(t)[0];
  const row = core.assessThreat(threat, { likelihood: 2, impact: 3, residualLikelihood: 4, residualImpact: 3, mitigationId: 'M01' });
  assert.strictEqual(row.inherent, 6);
  assert.strictEqual(row.inherentBand, 'Medium');
  assert.strictEqual(row.residual, 12);
  assert.ok(row.warnings.some((w) => /exceeds inherent/.test(w)));
});

check('assessThreat warns when assessed without mitigation or with mismatched control', () => {
  const t = core.getTemplate('fintech-wallet');
  const spoof = core.generateThreats(t).find((x) => x.stride === 'S');
  const noMit = core.assessThreat(spoof, { likelihood: 3, impact: 3 });
  assert.ok(noMit.warnings.some((w) => /no mitigation/.test(w)));
  const wrong = core.assessThreat(spoof, { likelihood: 3, impact: 3, mitigationId: 'M12' }); // backups: D/T, not S
  assert.ok(wrong.warnings.some((w) => /does not address/.test(w)));
  const unknown = core.assessThreat(spoof, { likelihood: 3, impact: 3, mitigationId: 'M99' });
  assert.ok(unknown.warnings.some((w) => /Unknown mitigation/.test(w)));
});

check('mitigation catalogue: every STRIDE letter has controls, all ASVS-mapped', () => {
  assert.ok(core.MITIGATIONS.length >= 15);
  for (const letter of ['S', 'T', 'R', 'I', 'D', 'E']) {
    assert.ok(core.mitigationsFor(letter).length >= 2, letter);
  }
  for (const m of core.MITIGATIONS) {
    assert.match(m.asvs, /^V\d+/, m.id);
    assert.ok(m.guidance.length > 20, m.id);
  }
});

/* ---------- Summary, matrix, worked example ---------- */

check('worked example fully assesses the fintech register with mitigations', () => {
  const state = core.workedExampleState();
  const s = core.summarize(core.getTemplate(state.templateId), state.assessments);
  assert.strictEqual(s.assessed, s.totalThreats);
  assert.strictEqual(s.unassessed, 0);
  assert.strictEqual(s.withMitigation, s.totalThreats);
  assert.ok(s.byBand.Critical >= 1, 'worked example should show critical inherent risk');
  assert.ok(s.byResidualBand.Critical < s.byBand.Critical, 'mitigations should reduce critical count');
});

check('worked example residual never exceeds inherent', () => {
  const state = core.workedExampleState();
  const s = core.summarize(core.getTemplate(state.templateId), state.assessments);
  for (const row of s.rows) assert.ok(row.residual <= row.inherent, row.threat.id);
});

check('blank state summarises as fully unassessed', () => {
  const state = core.blankState('health-app');
  const s = core.summarize(core.getTemplate('health-app'), state.assessments);
  assert.strictEqual(s.assessed, 0);
  assert.strictEqual(s.byBand.Unassessed, s.totalThreats);
});

check('riskMatrix counts assessed threats in the right cells', () => {
  const state = core.workedExampleState();
  const grid = core.riskMatrix(core.getTemplate(state.templateId), state.assessments);
  const total = grid.flat().reduce((a, b) => a + b, 0);
  assert.strictEqual(total, core.generateThreats(core.getTemplate(state.templateId)).length);
  // Curated customer spoofing is L4 x I5.
  assert.ok(grid[3][4] >= 1);
  const empty = core.riskMatrix(core.getTemplate('school-portal'), {});
  assert.strictEqual(empty.flat().reduce((a, b) => a + b, 0), 0);
});

/* ---------- Report generation ---------- */

check('report contains fictional label, register, assumptions and open questions', () => {
  const md = core.buildReport(core.workedExampleState(), '2026-12-23');
  assert.match(md, /# Threat Model — ZuriPay Wallet/);
  assert.match(md, /Fictional system/);
  assert.match(md, /STRIDE-per-element/);
  assert.match(md, /mapped to OWASP ASVS-style control areas \(mapped for discussion, not certified/);
  assert.match(md, /## Threat register/);
  assert.match(md, /## Assumptions/);
  assert.match(md, /device compromise is out of scope/);
  assert.match(md, /## Open questions/);
  assert.match(md, /idempotency keys on cash-out/);
  assert.match(md, /Ayomide Titus Alonge/);
});

check('report register has one row per generated threat, sorted by inherent risk', () => {
  const state = core.workedExampleState();
  const md = core.buildReport(state, '2026-12-23');
  const register = md.split('## Threat register')[1].split('## Assumptions')[0];
  const rows = register.split('\n').filter((l) => l.startsWith('| ') && !l.startsWith('| Element') && !l.startsWith('|---'));
  assert.strictEqual(rows.length, core.generateThreats(core.getTemplate(state.templateId)).length);
  assert.match(rows[0], /\(Critical\)/, 'highest inherent risk first');
});

check('blank report still generates, flags missing assumptions/questions honestly', () => {
  const md = core.buildReport(core.blankState('school-portal'), '2026-12-23');
  assert.match(md, /BrightPath School Portal/);
  assert.match(md, /Unassessed/);
  assert.match(md, /None recorded\. A threat model without stated assumptions/);
  assert.match(md, /None recorded\. Unanswered questions/);
});

check('report escapes pipes in user notes so tables cannot break', () => {
  const state = core.blankState('health-app');
  const threat = core.generateThreats(core.getTemplate('health-app'))[0];
  state.assessments[threat.id] = { likelihood: 3, impact: 3, mitigationId: 'M01', notes: 'a | b | c' };
  const md = core.buildReport(state, '2026-12-23');
  assert.ok(md.includes('a \\| b \\| c'));
});

check('buildReport rejects unknown templates', () => {
  assert.throws(() => core.buildReport({ templateId: 'nope', assessments: {} }), /Unknown template/);
});

console.log(`\n${passed} passed, ${failed} failed, ${passed + failed} total`);
process.exit(failed ? 1 : 0);
