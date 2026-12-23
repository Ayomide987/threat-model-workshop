'use strict';
/* Regenerates SAMPLE-REPORT.md from the worked example (fictional fintech). */
const fs = require('fs');
const path = require('path');
const core = require('../src/core');

const md = core.buildReport(core.workedExampleState(), '2026-12-23');
const out = path.join(__dirname, '..', 'SAMPLE-REPORT.md');
fs.writeFileSync(out, md);
console.log(`Wrote ${out} (${md.split('\n').length} lines)`);
