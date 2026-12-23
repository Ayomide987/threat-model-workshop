# Threat Model Workshop

**Lab project** · Cybersecurity track · Ayomide Titus Alonge, Ibadan, Nigeria

An interactive STRIDE threat-modelling tool for running a workshop in the room: pick a fictional system, read its data-flow diagram, work the generated STRIDE-per-element worksheet, score likelihood × impact, choose mitigations mapped to OWASP ASVS-style control areas, score residual risk, and export a Markdown threat model report with assumptions and open questions.

All three system templates are **fictional** and labelled as such everywhere — in the UI, in the templates, and in every exported report. Scores in the worked example are illustrative workshop judgements, not measurements of any real system.

## The problem

Threat modelling fails in two common ways: it never happens because the method feels academic, or it happens as unstructured brainstorming where coverage depends on who is loudest in the room. STRIDE-per-element fixes the second failure — every element of the diagram is systematically checked against the threat categories that apply to its type — but the classic table is tedious to run by hand on a whiteboard, and the output usually dies in a photo of sticky notes.

This lab makes the method runnable: the diagram, the coverage, the scoring, the mitigation catalogue, and the report are one flow, so a facilitator can go from blank template to a prioritised, exportable threat register in a single session.

## How it works

1. **Pick a fictional system** — ZuriPay Wallet (fintech), BrightPath School Portal, or CareBridge Health App. The fintech wallet ships as a **fully worked example** (all 48 generated threats assessed, mitigations chosen, assumptions and open questions written) so a facilitator can show a finished model before the room starts. The other two start blank.
2. **Read the data-flow diagram** — actors, processes, data stores, labelled flows, and dashed trust boundaries, rendered as SVG. Click any element or flow to filter the worksheet to it.
3. **Work the STRIDE worksheet** — threats are generated per element type (actor → Spoofing/Repudiation; process → all six; store/flow → Tampering/Information Disclosure/Denial of Service). Each row carries a plain-English threat statement for that element.
4. **Score inherent risk** — likelihood (1–5) × impact (1–5), banded Critical (15–25) / High (10–14) / Medium (5–9) / Low (1–4), with a live 5×5 matrix and band summary.
5. **Choose a mitigation** from an 18-control catalogue, each mapped to an OWASP ASVS-style control area (e.g. V4 Access Control, V9 Communications). **Mapped means aligned for discussion — not certified, verified, or a compliance claim.** The catalogue is filtered to controls that address the row's STRIDE category, and the tool warns if a mismatched control is forced in via state.
6. **Score residual risk** assuming the mitigation is implemented *and tested*. The tool warns if residual exceeds inherent.
7. **Record assumptions and open questions** — the report calls out their absence rather than letting scope hide.
8. **Export** a Markdown report: system summary, assets, DFD element table, trust boundaries, risk summary, highest residual risks, the full threat register sorted by inherent risk, assumptions, open questions, and method limits. State persists in the browser (localStorage) between sessions.

In the worked example, inherent risk starts at 3 Critical / 29 High and, after the chosen mitigations, residual risk is 0 Critical / 2 High — the two remaining Highs are exactly the conversation a facilitator wants: where mitigation reduces likelihood but impact stays severe (account takeover, IDOR on money movement).

## Method notes

- **STRIDE-per-element** (Microsoft's STRIDE applied per DFD element type) guarantees systematic coverage of the *diagram*. It does not guarantee completeness of imagination: business-logic abuse, insider misuse, and supply-chain compromise are better surfaced with **attack trees / abuse cases** alongside STRIDE, which is why the report's method section says so explicitly.
- **Likelihood × impact** is an ordinal prioritisation aid for sequencing work in a workshop. It is not a probability, not expected loss, and the bands should be recalibrated to the organisation's risk appetite before real use.
- **Facilitation:** project the DFD, agree assets and boundaries first, then walk element by element. Score in the room, argue about impact before likelihood, and capture every "we don't know" as an open question with an owner after the session.

## Run it

Zero dependencies. Node 18+ for the server/tests; the UI itself is vanilla HTML/CSS/JS.

```bash
npm start        # http://127.0.0.1:4188
npm test         # 25 checks
npm run report   # regenerate SAMPLE-REPORT.md from the worked example
```

Or open `index.html` directly in a browser — everything except the health endpoint works from the file.

## Architecture

- `src/core.js` — all domain logic, shared verbatim between browser and Node: STRIDE catalogue and per-element applicability, the three fictional templates, DFD validation, threat generation/coverage, risk scoring/bands, mitigation catalogue, summary/matrix, worked-example state, and Markdown report generation.
- `app.js` — UI rendering (SVG DFD, worksheet, matrix), localStorage persistence, export/copy.
- `server.js` — zero-dependency static server with path-traversal guard and `/api/health`.
- `test/run-tests.js` — 25 checks actually run: STRIDE coverage completeness per template, hand-checked threat counts, band boundaries, residual>inherent and mismatched-mitigation warnings, DFD validation failures, matrix counts, and report generation (fictional labelling, register row count/sort, pipe escaping, honest blank-state handling).
- `SAMPLE-REPORT.md` — generated worked-example report (fictional fintech wallet).

## Limitations (stated, not hidden)

- Templates are fixed fictional architectures — there is no free-form DFD editor yet, so modelling a real system means editing template data in `src/core.js`.
- STRIDE-per-element coverage is systematic, not exhaustive; no attack-tree builder, no LINDDUN privacy analysis, no MITRE ATT&CK mapping in this version.
- Scores are unaided workshop judgements; there is no calibration data, no multi-user collaboration, and no persistence beyond the browser.
- ASVS mapping is chapter-level alignment for discussion. It is not an ASVS verification, and selecting a mitigation in the tool is not evidence it exists in any codebase.
- Residual risk assumes mitigations are implemented and tested; the tool cannot check that.

## Production next steps

Free-form DFD editor with element/flow CRUD and boundary containment checks; attack-tree and abuse-case views linked to register rows; LINDDUN privacy categories for health/education contexts; multi-user sessions with comment/owner tracking on open questions; export to issue trackers (one ticket per High/Critical residual); ASVS requirement-level mapping with verification status; saved model versioning and diff between workshops.

## Interview talking points

- Why STRIDE-per-element over free brainstorming: coverage you can audit — the test suite proves every applicable category is generated for every element.
- Why actors only get S/R and stores/flows get T/I/D — and where that classic table is too thin (repudiation on stores, elevation via flows).
- Why residual impact often stays severe in fintech (account takeover, ledger tampering): mitigations mostly buy likelihood, so detection and reconciliation matter as much as prevention.
- Why the report foregrounds assumptions and open questions: most real-world model failures are scope failures, not category failures.
- Honest labelling as a security habit: fictional templates, mapped-not-certified controls, judgements-not-measurements.

---

*Lab project by Ayomide Titus Alonge (Ibadan, Nigeria) — part of a portfolio where every piece is labelled shipped / in build / lab / concept, and lab work is never dressed up as client experience.*
