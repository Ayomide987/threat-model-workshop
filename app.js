'use strict';
/* Threat Model Workshop UI. Domain logic lives in src/core.js (ThreatCore). */
const C = window.ThreatCore;
const $ = (sel) => document.querySelector(sel);

const STORAGE_KEY = 'threat-model-workshop:v1';
let state = loadState();
let elementFilter = '';

function defaultState() {
  // Fintech ships as the worked example; others start blank when picked.
  return C.workedExampleState();
}

function loadState() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed && C.getTemplate(parsed.templateId)) return parsed;
    }
  } catch (_) { /* storage unavailable — run in-memory */ }
  return defaultState();
}

function saveState() {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    $('#saveState').textContent = 'Saved in this browser.';
  } catch (_) {
    $('#saveState').textContent = 'Browser storage unavailable — export before closing.';
  }
}

function template() { return C.getTemplate(state.templateId); }

function assessmentFor(threatId) {
  if (!state.assessments[threatId]) state.assessments[threatId] = {};
  return state.assessments[threatId];
}

/* ---------------- Template picker ---------------- */

function renderTemplates() {
  const wrap = $('#templatePicker');
  wrap.innerHTML = '';
  for (const t of C.TEMPLATES) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'template';
    btn.setAttribute('role', 'radio');
    btn.setAttribute('aria-checked', String(t.id === state.templateId));
    const coverage = C.strideCoverage(t);
    btn.innerHTML = `<strong>${t.name}</strong><span>${t.sector} · fictional · ${t.elements.length} elements · ${t.flows.length} flows · ${coverage.total} generated threats</span>`;
    btn.addEventListener('click', () => {
      if (state.templateId === t.id) return;
      state = t.id === 'fintech-wallet' ? C.workedExampleState() : C.blankState(t.id);
      elementFilter = '';
      saveState();
      renderAll();
    });
    wrap.appendChild(btn);
  }
  const t = template();
  $('#templateSummary').textContent = `${t.summary} Assets: ${t.assets.join('; ')}.`;
}

/* ---------------- Data-flow diagram (SVG) ---------------- */

const NODE_W = 132;
const NODE_H = 52;
const TYPE_FILL = { actor: '#1e3a5f', process: '#123f3a', store: '#3b2f5e' };
const TYPE_STROKE = { actor: '#60a5fa', process: '#2dd4bf', store: '#a78bfa' };

function svgEl(tag, attrs, text) {
  const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
  if (text !== undefined) el.textContent = text;
  return el;
}

function wrapLabel(name, max) {
  const words = name.split(' ');
  const lines = [];
  let line = '';
  for (const w of words) {
    if ((line + ' ' + w).trim().length > max && line) { lines.push(line); line = w; }
    else line = (line + ' ' + w).trim();
  }
  if (line) lines.push(line);
  return lines.slice(0, 3);
}

function renderDfd() {
  const t = template();
  const svg = $('#dfd');
  svg.innerHTML = '';
  const defs = svgEl('defs');
  const marker = svgEl('marker', { id: 'arrow', viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse' });
  marker.appendChild(svgEl('path', { d: 'M0,0 L10,5 L0,10 z', fill: '#94a3b8' }));
  defs.appendChild(marker);
  svg.appendChild(defs);

  for (const b of t.boundaries) {
    svg.appendChild(svgEl('rect', {
      x: b.x, y: b.y, width: b.w, height: b.h, rx: 14,
      fill: 'rgba(245,158,11,0.05)', stroke: '#f59e0b', 'stroke-dasharray': '7 6', 'stroke-width': 1.5,
    }));
    svg.appendChild(svgEl('text', { x: b.x + 12, y: b.y + 20, fill: '#fbbf24', 'font-size': 13, 'font-weight': 600 }, b.label));
  }

  for (const f of t.flows) {
    const from = C.elementById(t, f.from);
    const to = C.elementById(t, f.to);
    if (!from || !to) continue;
    const x1 = from.x + NODE_W / 2, y1 = from.y + NODE_H / 2;
    const x2 = to.x + NODE_W / 2, y2 = to.y + NODE_H / 2;
    const g = svgEl('g', { style: 'cursor:pointer', tabindex: 0, role: 'button', 'aria-label': `Filter worksheet to flow ${f.label}` });
    g.appendChild(svgEl('line', { x1, y1, x2, y2, stroke: '#94a3b8', 'stroke-width': 1.6, 'marker-end': 'url(#arrow)' }));
    const label = svgEl('text', {
      x: (x1 + x2) / 2, y: (y1 + y2) / 2 - 5, fill: '#cbd5e1', 'font-size': 11,
      'text-anchor': 'middle', style: 'paint-order:stroke;stroke:#0b1222;stroke-width:3px',
    }, f.label);
    g.appendChild(label);
    const pick = () => { elementFilter = f.id; renderWorksheet(); renderFilterState(); };
    g.addEventListener('click', pick);
    g.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(); } });
    svg.appendChild(g);
  }

  for (const el of t.elements) {
    const g = svgEl('g', { style: 'cursor:pointer', tabindex: 0, role: 'button', 'aria-label': `Filter worksheet to ${el.name} (${el.type})` });
    const common = {
      fill: TYPE_FILL[el.type], stroke: elementFilter === el.id ? '#38bdf8' : TYPE_STROKE[el.type],
      'stroke-width': elementFilter === el.id ? 3 : 1.8,
    };
    if (el.type === 'actor') {
      g.appendChild(svgEl('rect', { x: el.x, y: el.y, width: NODE_W, height: NODE_H, rx: 26, ...common }));
    } else if (el.type === 'store') {
      g.appendChild(svgEl('path', {
        d: `M ${el.x} ${el.y + 8} a ${NODE_W / 2} 8 0 0 1 ${NODE_W} 0 v ${NODE_H - 16} a ${NODE_W / 2} 8 0 0 1 ${-NODE_W} 0 z`,
        ...common,
      }));
      g.appendChild(svgEl('path', {
        d: `M ${el.x} ${el.y + 8} a ${NODE_W / 2} 8 0 0 0 ${NODE_W} 0`,
        fill: 'none', stroke: TYPE_STROKE[el.type], 'stroke-width': 1.2,
      }));
    } else {
      g.appendChild(svgEl('rect', { x: el.x, y: el.y, width: NODE_W, height: NODE_H, rx: 8, ...common }));
    }
    const lines = wrapLabel(el.name, 17);
    lines.forEach((line, i) => {
      g.appendChild(svgEl('text', {
        x: el.x + NODE_W / 2,
        y: el.y + NODE_H / 2 + (i - (lines.length - 1) / 2) * 15 + 5,
        fill: '#e8eef9', 'font-size': 13, 'font-weight': 600, 'text-anchor': 'middle',
      }, line));
    });
    g.appendChild(svgEl('text', {
      x: el.x + NODE_W / 2, y: el.y + NODE_H + 16,
      fill: '#9fb0cc', 'font-size': 11, 'text-anchor': 'middle',
    }, el.type));
    const pick = () => { elementFilter = el.id; renderDfd(); renderWorksheet(); renderFilterState(); };
    g.addEventListener('click', pick);
    g.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(); } });
    svg.appendChild(g);
  }
}

function renderFilterState() {
  const btn = $('#clearFilter');
  btn.hidden = !elementFilter;
  if (elementFilter) {
    const item = C.dfdItems(template()).find((i) => i.id === elementFilter);
    btn.textContent = `Clear element filter (${item ? item.name : elementFilter})`;
  }
}

/* ---------------- Summary + matrix ---------------- */

function renderSummary() {
  const s = C.summarize(template(), state.assessments);
  const stat = (label, value) => `<div class="stat"><strong>${value}</strong><span class="muted small">${label}</span></div>`;
  $('#summary').innerHTML = `<div class="summary-grid">
    ${stat('generated threats', s.totalThreats)}
    ${stat('assessed', `${s.assessed}/${s.totalThreats}`)}
    ${stat('with mitigation', s.withMitigation)}
    ${stat('critical (inherent)', s.byBand.Critical)}
    ${stat('high (inherent)', s.byBand.High)}
    ${stat('critical (residual)', s.byResidualBand.Critical)}
    ${stat('high (residual)', s.byResidualBand.High)}
    ${stat('unassessed', s.unassessed)}
  </div>
  ${s.topResidual.length ? `<p class="small muted" style="margin-bottom:.2rem">Highest residual risks:</p><ul class="small" style="margin-top:.2rem">${s.topResidual.map((r) => `<li><span class="band ${r.residualBand}">${r.residual} ${r.residualBand}</span> — ${r.threat.elementName}: ${r.threat.strideName}</li>`).join('')}</ul>` : '<p class="small muted">Score threats to see residual-risk leaders.</p>'}`;

  const grid = C.riskMatrix(template(), state.assessments);
  const cellClass = (l, i) => {
    const band = C.riskBand(l * i);
    return band === 'Critical' ? 'c-crit' : band === 'High' ? 'c-high' : band === 'Medium' ? 'c-med' : 'c-low';
  };
  let html = '<table class="matrix" aria-label="Risk matrix counts"><tr><th></th>';
  for (let i = 1; i <= 5; i++) html += `<th title="Impact ${i}: ${C.IMPACT_LABELS[i]}">I${i}</th>`;
  html += '</tr>';
  for (let l = 5; l >= 1; l--) {
    html += `<tr><th title="Likelihood ${l}: ${C.LIKELIHOOD_LABELS[l]}">L${l}</th>`;
    for (let i = 1; i <= 5; i++) {
      const n = grid[l - 1][i - 1];
      html += `<td class="${cellClass(l, i)}" title="Likelihood ${l} × impact ${i} = ${l * i} (${C.riskBand(l * i)}): ${n} threat(s)">${n || ''}</td>`;
    }
    html += '</tr>';
  }
  $('#matrix').innerHTML = html + '</table>';
}

/* ---------------- Worksheet ---------------- */

function scoreSelect(value, labels, ariaLabel) {
  const sel = document.createElement('select');
  sel.setAttribute('aria-label', ariaLabel);
  const blank = document.createElement('option');
  blank.value = ''; blank.textContent = '—';
  sel.appendChild(blank);
  for (let n = 1; n <= 5; n++) {
    const opt = document.createElement('option');
    opt.value = String(n);
    opt.textContent = `${n} ${labels[n]}`;
    if (value === n) opt.selected = true;
    sel.appendChild(opt);
  }
  return sel;
}

function bandCell(score, band) {
  const td = document.createElement('td');
  td.innerHTML = score === null
    ? '<span class="band Unassessed">Unassessed</span>'
    : `<span class="band ${band}">${score} ${band}</span>`;
  return td;
}

function renderWorksheet() {
  const t = template();
  const bandFilter = $('#bandFilter').value;
  const tbody = $('#worksheet tbody');
  tbody.innerHTML = '';
  let shown = 0;
  for (const threat of C.generateThreats(t)) {
    if (elementFilter && threat.elementId !== elementFilter) continue;
    const a = state.assessments[threat.id] || {};
    const assessed = C.assessThreat(threat, a);
    if (bandFilter && assessed.inherentBand !== bandFilter) continue;
    shown += 1;
    const tr = document.createElement('tr');

    const tdEl = document.createElement('td');
    tdEl.innerHTML = `<strong>${threat.elementName}</strong><br><span class="muted small">${threat.elementType}</span>`;
    tr.appendChild(tdEl);

    const tdStride = document.createElement('td');
    tdStride.innerHTML = `<span class="stride-badge" title="${threat.property}">${threat.stride}</span><br><span class="small">${threat.strideName}</span>`;
    tr.appendChild(tdStride);

    const tdThreat = document.createElement('td');
    tdThreat.textContent = threat.statement;
    if (assessed.warnings.length) {
      const warn = document.createElement('span');
      warn.className = 'warn';
      warn.textContent = assessed.warnings.join(' ');
      tdThreat.appendChild(warn);
    }
    tr.appendChild(tdThreat);

    const bind = (field, labels, label) => {
      const td = document.createElement('td');
      const sel = scoreSelect(a[field], labels, `${label} for ${threat.elementName} ${threat.strideName}`);
      sel.addEventListener('change', () => {
        const rec = assessmentFor(threat.id);
        rec[field] = sel.value ? Number(sel.value) : undefined;
        saveState(); renderSummary(); renderWorksheet();
      });
      td.appendChild(sel);
      return td;
    };
    tr.appendChild(bind('likelihood', C.LIKELIHOOD_LABELS, 'Likelihood'));
    tr.appendChild(bind('impact', C.IMPACT_LABELS, 'Impact'));
    tr.appendChild(bandCell(assessed.inherent, assessed.inherentBand));

    const tdMit = document.createElement('td');
    const mitSel = document.createElement('select');
    mitSel.setAttribute('aria-label', `Mitigation for ${threat.elementName} ${threat.strideName}`);
    const none = document.createElement('option');
    none.value = ''; none.textContent = '— none selected —';
    mitSel.appendChild(none);
    for (const m of C.mitigationsFor(threat.stride)) {
      const opt = document.createElement('option');
      opt.value = m.id;
      opt.textContent = `${m.id} ${m.title} [${m.asvs}]`;
      opt.title = m.guidance;
      if (a.mitigationId === m.id) opt.selected = true;
      mitSel.appendChild(opt);
    }
    mitSel.addEventListener('change', () => {
      assessmentFor(threat.id).mitigationId = mitSel.value || undefined;
      saveState(); renderSummary(); renderWorksheet();
    });
    tdMit.appendChild(mitSel);
    tr.appendChild(tdMit);

    tr.appendChild(bind('residualLikelihood', C.LIKELIHOOD_LABELS, 'Residual likelihood'));
    tr.appendChild(bind('residualImpact', C.IMPACT_LABELS, 'Residual impact'));
    tr.appendChild(bandCell(assessed.residual, assessed.residualBand));

    const tdStatus = document.createElement('td');
    const statusSel = document.createElement('select');
    statusSel.setAttribute('aria-label', `Status for ${threat.elementName} ${threat.strideName}`);
    for (const s of ['Open', 'Mitigation planned', 'Mitigated & tested', 'Accepted risk', 'Not applicable']) {
      const opt = document.createElement('option');
      opt.textContent = s;
      if ((a.status || 'Open') === s) opt.selected = true;
      statusSel.appendChild(opt);
    }
    statusSel.addEventListener('change', () => {
      assessmentFor(threat.id).status = statusSel.value;
      saveState();
    });
    tdStatus.appendChild(statusSel);
    tr.appendChild(tdStatus);

    const tdNotes = document.createElement('td');
    const notes = document.createElement('textarea');
    notes.value = a.notes || '';
    notes.setAttribute('aria-label', `Notes for ${threat.elementName} ${threat.strideName}`);
    notes.addEventListener('change', () => {
      assessmentFor(threat.id).notes = notes.value;
      saveState();
    });
    tdNotes.appendChild(notes);
    tr.appendChild(tdNotes);

    tbody.appendChild(tr);
  }
  $('#rowCount').textContent = `${shown} threat(s) shown`;
}

/* ---------------- Export / misc ---------------- */

function downloadReport() {
  const md = C.buildReport(state);
  const blob = new Blob([md], { type: 'text/markdown' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `threat-model-${state.templateId}.md`;
  a.click();
  URL.revokeObjectURL(url);
}

async function copyReport() {
  const md = C.buildReport(state);
  try {
    await navigator.clipboard.writeText(md);
    $('#copyBtn').textContent = 'Copied ✓';
  } catch (_) {
    $('#copyBtn').textContent = 'Copy failed — use Export';
  }
  setTimeout(() => { $('#copyBtn').textContent = 'Copy report'; }, 2000);
}

function renderAll() {
  renderTemplates();
  renderDfd();
  renderFilterState();
  renderSummary();
  renderWorksheet();
  $('#assumptions').value = state.assumptions || '';
  $('#openQuestions').value = state.openQuestions || '';
}

$('#exportBtn').addEventListener('click', downloadReport);
$('#copyBtn').addEventListener('click', copyReport);
$('#bandFilter').addEventListener('change', renderWorksheet);
$('#clearFilter').addEventListener('click', () => { elementFilter = ''; renderDfd(); renderWorksheet(); renderFilterState(); });
$('#resetBtn').addEventListener('click', () => {
  state = state.templateId === 'fintech-wallet' ? C.workedExampleState() : C.blankState(state.templateId);
  elementFilter = '';
  saveState();
  renderAll();
});
$('#assumptions').addEventListener('change', (e) => { state.assumptions = e.target.value; saveState(); });
$('#openQuestions').addEventListener('change', (e) => { state.openQuestions = e.target.value; saveState(); });

renderAll();
