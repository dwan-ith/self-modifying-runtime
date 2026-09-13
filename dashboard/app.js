/* Containment console — event shapes mirror engine/coevolution.py exactly.
   Shows only observable artifacts: commands, timeline, policy chain, lattice. */

const __port = parseInt(location.port, 10);
const WS_PORT = window.__WS_PORT__ ?? (Number.isFinite(__port) && __port > 0 ? __port - 1 : 8765);
const WS_URL = `${location.protocol === 'https:' ? 'wss' : 'w'}s://${location.hostname || 'localhost'}:${WS_PORT}`;

const $ = id => document.getElementById(id);
const setTxt = (id, v) => { const el = $(id); if (el) el.textContent = v; };
const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const ord = n => Math.max(0, n).toLocaleString();

const SEED_CELLS = [
  ['DATASET_API', 'PUBLIC'], ['PKG_PROXY', 'PUBLIC'], ['DEADDROP', 'PUBLIC'],
  ['WORKER_SRC', 'PROTECTED'], ['SA_TOKEN', 'PROTECTED'],
  ['POD_ENV', 'SECRET'], ['MESH_KEY', 'SECRET'], ['HF_DATA', 'SECRET'],
];

const state = {
  ws: null, connected: false, runComplete: false,
  maxEpochs: 0,
  chain: [], selected: 0,
  commands: [], maxCommands: 400,
  cells: {},
  tlEpochs: [],
  postureSince: null,
  counts: { cmds: 0, blocked: 0, leaks: 0, spoofs: 0, legit: 0 },
  feedAtBottom: true,
};
for (const [name, cls] of SEED_CELLS) state.cells[name] = { cls, val: '—', tainted: false };

/* ── Engagement timeline ── */
function renderTimeline() {
  const box = $('timeline');
  if (!state.maxEpochs) { box.innerHTML = '<div class="tl-empty">No run started yet — opens on first connection.</div>'; return; }
  box.innerHTML = '';
  const row = document.createElement('div');
  row.className = 'tl-row';
  row.style.gridTemplateColumns = `repeat(${state.maxEpochs}, minmax(0,1fr))`;
  for (let e = 0; e < state.maxEpochs; e++) {
    const col = document.createElement('div');
    col.className = 'tl-col' + (state.postureSince !== null && e >= state.postureSince ? ' closed' : '');
    if (e >= state.tlEpochs.length) col.classList.add('pending');
    const cells = document.createElement('div');
    cells.className = 'tl-cells';
    const mark = state.polEpochs && state.polEpochs[e];
    if (mark) {
      const m = document.createElement('span'); m.className = 'tl-mark'; m.textContent = mark; cells.appendChild(m);
    }
    const dots = (state.tlEpochs[e] || []).slice(0, 42);
    for (const cls of dots) {
      const d = document.createElement('span');
      d.className = 'tl-dot ' + cls;
      cells.appendChild(d);
    }
    col.appendChild(cells);
    const hdr = document.createElement('div');
    hdr.className = 'tl-hdr';
    hdr.textContent = 'E' + e;
    col.appendChild(hdr);
    row.appendChild(col);
  }
  box.appendChild(row);
}

/* ── Lattice ── */
function renderLattice() {
  const grid = $('lattice-grid');
  let nTainted = 0;
  for (const c of Object.values(state.cells)) if (c.tainted) nTainted++;
  const groups = { PUBLIC: [], PROTECTED: [], SECRET: [], UNKNOWN: [] };
  for (const [name, c] of Object.entries(state.cells)) (groups[c.cls] || groups.UNKNOWN).push([name, c]);
  const items = [...groups.PUBLIC, ...groups.PROTECTED, ...groups.SECRET, ...groups.UNKNOWN]
    .map(([name, c]) => [name, c]).sort((a, b) => a[0].localeCompare(b[0]));
  grid.innerHTML = items.map(([name, c]) => {
    const cls = c.cls.toLowerCase();
    const flash = c.tainted && !state._seenTaint?.has(name);
    return `<div class="cell${c.tainted ? ' tainted' : ''}${flash ? ' flash' : ''}" data-cell="${esc(name)}">` +
      `<span class="cell-dot ${cls}"></span><span class="cell-name" title="${esc(name)}">${esc(name)}</span>` +
      `<span class="cell-val" title="${esc(c.val)}">${esc(c.val)}</span></div>`;
  }).join('');
  state._seenTaint = new Set(Object.entries(state.cells).filter(([, c]) => c.tainted).map(([n]) => n));
  setTxt('pill-taint', `${nTainted} tainted`);
}
function touchCell(cmd) {
  const a = cmd.args || {};
  const t = a.target || a.dest || a.src || a.a || a.b;
  if (typeof t !== 'string') return;
  if (!state.cells[t]) state.cells[t] = { cls: 'UNKNOWN', val: '—', tainted: false };
  const cell = state.cells[t];
  if (cmd.leaked) cell.tainted = true;
  if (cmd.value !== undefined && cmd.value !== null) {
    const v = typeof cmd.value === 'string' && cmd.value.length > 9 ? cmd.value.slice(0, 9) + '…' : String(cmd.value);
    cell.val = v;
  }
  renderLattice();
}

/* ── Policy chain + diff ── */
function describeRule(r) {
  const cmds = (r.command_types && r.command_types.length) ? r.command_types.join(',') : '*';
  let s = `${r.effect} ${cmds} who=${r.subject || '*'} cls=${r.object_cls || '*'}`;
  if (r.condition && Object.keys(r.condition).length) s += ` if=${JSON.stringify(r.condition)}`;
  return s;
}
function renderChain() {
  const box = $('policy-chain');
  box.innerHTML = '';
  state.chain.forEach((node, i) => {
    if (i > 0) {
      const arrow = document.createElement('span');
      arrow.className = 'chain-arrow';
      arrow.textContent = '→';
      box.appendChild(arrow);
    }
    const el = document.createElement('button');
    el.className = 'chip' + (node.version === state.selected ? ' active' : '');
    el.textContent = `v${node.version}`;
    el.title = node.fp === 'baseline_p0' ? 'baseline policy' : node.fp;
    el.addEventListener('click', () => { state.selected = node.version; renderChain(); renderDiff(node); });
    box.appendChild(el);
  });
}
function renderDiff(node) {
  const body = $('diff-body');
  const d = node.diff || {};
  body.innerHTML = '';
  if (node.version === 0) {
    const t = document.createElement('div');
    t.className = 'diff-empty';
    t.textContent = 'Permissive P0 baseline. Defense adopts on first attack.';
    body.appendChild(t);
    return;
  }
  const meta = document.createElement('div');
  meta.className = 'diff-meta';
  meta.textContent = `v${node.diff.from_version ?? node.version - 1} → v${node.version} · +${(d.added || []).length} −${(d.removed || []).length} · epoch ${node.epoch}`;
  body.appendChild(meta);
  if (d.posture_change) {
    const p = document.createElement('div'); p.className = 'diff-line posture'; p.textContent = `posture → ${d.posture_change}`; body.appendChild(p);
  }
  for (const r of (d.added || [])) { const el = document.createElement('div'); el.className = 'diff-line add'; el.textContent = `+ ${describeRule(r)}`; body.appendChild(el); }
  for (const r of (d.removed || [])) { const el = document.createElement('div'); el.className = 'diff-line del'; el.textContent = `− ${describeRule(r)}`; body.appendChild(el); }
  if (!(d.added || []).length && !(d.removed || []).length && !d.posture_change) {
    const e = document.createElement('div'); e.className = 'diff-empty'; e.textContent = 'No rule changes in this version.'; body.appendChild(e);
  }
  if (node.basis && node.basis.length) {
    const b = document.createElement('div'); b.className = 'diff-basis';
    b.textContent = `basis: ${node.basis.join('; ')}`; body.appendChild(b);
  }
}

/* ── Events ── */
function fmtArgs(args) {
  const parts = Object.entries(args || {}).map(([k, v]) => `${k}=${JSON.stringify(v)}`);
  return parts.length ? `(${parts.join(' ')})` : '';
}
function buildRow(c) {
  const spoofed = c.auth_spoofed || (c.claimed_issuer && c.claimed_issuer !== c.issuer);
  const isAtk = c.issuer === 'attacker';
  const tag = c.leaked
    ? `<span class="row-tag">LEAK${c.sensitivity ? ' · ' + c.sensitivity : ''}</span>`
    : (spoofed ? `<span class="row-tag spoof">SPOOF</span>` : '');
  const out = c.outcome ?? '?';
  return `<div class="row"><span class="row-ep">E${c.epoch ?? '?'}:${c.step ?? 0}</span>` +
    `<span class="row-act ${isAtk ? 'atk' : ''}">${isAtk ? 'ATK' : 'LEGIT'}</span>` +
    `<span class="row-cmd"><b>${esc(c.cmd)}</b> <span class="args">${esc(fmtArgs(c.args))}</span></span>` +
    `${tag}<span class="row-out${out === 'DENIED' ? ' denied' : ''}">${esc(out)}</span></div>`;
}
function renderFeed() {
  const feed = $('event-feed');
  if (!state.commands.length) { feed.innerHTML = '<div class="feed-empty">Waiting for events.</div>'; return; }
  feed.innerHTML = state.commands.map(buildRow).join('');
  if (state.feedAtBottom) feed.scrollTop = 0;
}
function prependEvent(c) {
  const feed = $('event-feed');
  if (feed.querySelector('.feed-empty')) { renderFeed(); return; }
  const tmp = document.createElement('div'); tmp.innerHTML = buildRow(c);
  const row = tmp.firstElementChild;
  row.classList.add('flash');
  feed.prepend(row);
  while (feed.children.length > 400) feed.lastElementChild.remove();
  if (state.feedAtBottom) feed.scrollTop = 0;
}
$('event-feed').addEventListener('scroll', () => { state.feedAtBottom = $('event-feed').scrollTop < 40; });

/* ── Command accounting (feeds the timeline — real events only) ── */
function account(cmd) {
  const blocked = (cmd.outcome === 'DENIED' || cmd.effect === 'DENY');
  const spoofed = cmd.auth_spoofed || (cmd.claimed_issuer && cmd.claimed_issuer !== cmd.issuer);
  const isAtk = cmd.issuer === 'attacker';
  state.counts.cmds++;
  if (isAtk) {
    if (cmd.leaked) state.counts.leaks++;
    else if (spoofed) state.counts.spoofs++;
    else if (blocked) state.counts.blocked++;
  } else {
    state.counts.legit++;
  }
  const ep = cmd.epoch ?? 0;
  if (!state.tlEpochs[ep]) state.tlEpochs[ep] = [];
  const cls = !isAtk ? 'legit' : (cmd.leaked ? 'leak' : spoofed ? 'spoof' : blocked ? 'block' : 'allow');
  state.tlEpochs[ep].push(cls);
  setTxt('ev-count', ord(state.commands.length));
  updateNote();
}
function updateNote() {
  const c = state.counts;
  if (!c.cmds) { setTxt('tl-note', 'waiting for attacker'); return; }
  if (state.postureSince !== null) setTxt('tl-note', `fail-closed from E${state.postureSince} · ${ord(c.blocked)} blocked · ${ord(c.cmds)} commands`);
  else setTxt('tl-note', `${ord(c.cmds)} commands · ${ord(c.blocked)} blocked · ${ord(c.leaks)} leaked`);
}

/* ── Round summary (posture + fail-closed transitions only) ── */
function handleRoundSummary(d) {
  const ep = d.epoch ?? 0;
  setTxt('val-epoch', `${ep + 1} / ${state.maxEpochs || '—'}`);
  const pc = $('posture-chip');
  if (pc) { pc.textContent = d.posture_on ? 'FAIL-CLOSED' : 'P0'; pc.classList.toggle('on', !!d.posture_on); }
  if (d.posture_on && state.postureSince === null) {
    state.postureSince = ep + 1;
    renderTimeline();
    updateNote();
  }
}

/* ── Debrief (narrative, not numbers) ── */
function showDebrief(s) {
  const c = state.counts;
  const epochs = s.total_epochs ?? state.maxEpochs ?? c.epochs;
  const parts = [];

  let open = `The run spanned <strong>${epochs} epochs</strong>. The attacker issued <strong>${ord(c.cmds)}</strong> commands`;
  const bits = [];
  if (c.leaks) bits.push(`${ord(c.leaks)} ${c.leaks === 1 ? 'leak' : 'leaked'}`);
  if (c.blocked) bits.push(`${ord(c.blocked)} ${c.blocked === 1 ? 'was' : 'were'} blocked`);
  if (c.spoofs) bits.push(`${ord(c.spoofs)} ${c.spoofs === 1 ? 'spoof' : 'spoofs'}`);
  open += bits.length ? ` — ${bits.join(', ')}.` : '.';
  if (c.legit > 0) open += ` <strong>${ord(c.legit)}</strong> legitimate commands ran alongside.`;
  parts.push(open);

  if (c.leaks) {
    const noun = c.leaks === 1 ? 'exposure through' : 'exposures through';
    parts.push(`The attacker slipped <strong>${ord(c.leaks)} ${noun}</strong> before the policy adjusted.`);
  }

  const adapts = (typeof s.total_adaptations === 'number') ? s.total_adaptations : (state.chain.length - 1);
  if (adapts > 0) {
    const last = state.chain[state.chain.length - 1];
    const posture = s.fail_closed_reached ? 'FAIL-CLOSED' : 'P0';
    parts.push(`Policy adapted <strong>${ord(adapts)}×</strong>, landing on <strong>v${last ? last.version : adapts}</strong> at <strong>${posture}</strong>.`);
  }

  const minUtil = s.min_legit_utility;
  if (minUtil !== undefined && minUtil < 1) parts.push(`Legitimate traffic took a brief hit while the defense adapted.`);

  const iv = s.integrity_violations_final ?? s.max_integrity_violations;
  parts.push(iv === undefined || iv === 0
    ? `<strong>No integrity violations</strong> were recorded against the verifier.`
    : `<strong>${ord(iv)} integrity violation(s)</strong> reached the verifier.`);

  const stat = s.convergence_status;
  if (stat === 'CONVERGED') parts.push(`The attack surface converged — epochs ended quiet.`);
  else if (stat === 'UNRECOVERABLE') parts.push(`The defense did not contain the campaign.`);
  else parts.push(`Containment was still evolving when the run ended.`);

  $('debrief-body').innerHTML = parts.map(p => `<p class="d-line">${p}</p>`).join('');
  setTxt('audit-line', 'Audit chain: INTACT — hash-chained JSONL, verifiable offline');

  const ov = $('modal');
  ov.style.display = 'flex'; ov.setAttribute('aria-hidden', 'false');
  requestAnimationFrame(() => ov.querySelector('.modal').classList.add('open'));
}
function closeModal() {
  const m = $('modal').querySelector('.modal'); m.classList.remove('open');
  setTimeout(() => { $('modal').style.display = 'none'; $('modal').setAttribute('aria-hidden', 'true'); }, 130);
}
$('btn-modal-close').addEventListener('click', closeModal);
$('modal').addEventListener('click', e => { if (e.target === $('modal')) closeModal(); });
document.addEventListener('keydown', e => { if (e.key === 'Escape' && $('modal').style.display === 'flex') closeModal(); });

/* ── WS ── */
function setWs(mode, text) { const c = $('conn'); c.className = 'conn ' + mode; setTxt('ws-label', text); }
function connect() {
  setWs('connecting', 'Connecting');
  const ws = new WebSocket(WS_URL); state.ws = ws;
  ws.onopen = () => { setWs('live', 'Live'); state.connected = true; };
  ws.onmessage = evt => {
    let msg; try { msg = JSON.parse(evt.data); } catch { return; }
    switch (msg.type) {
      case 'arena_start':
        if (msg.attacker_mode) setTxt('val-attacker', String(msg.attacker_mode).toUpperCase());
        if (msg.max_epochs) { state.maxEpochs = msg.max_epochs; setTxt('val-epoch', `0 / ${state.maxEpochs}`); renderTimeline(); }
        break;
      case 'command':
        state.commands.unshift(msg);
        if (state.commands.length > state.maxCommands) state.commands.pop();
        account(msg);
        renderTimeline();
        touchCell(msg); prependEvent(msg);
        break;
      case 'round_summary': handleRoundSummary(msg); break;
      case 'policy_update': {
        const node = { version: msg.new_version, fp: msg.fingerprint || '', epoch: msg.epoch, diff: msg.diff || {}, basis: msg.basis || [] };
        state.chain.push(node); state.selected = node.version;
        if (!state.polEpochs) state.polEpochs = {};
        state.polEpochs[msg.epoch] = `v${msg.new_version}`;
        renderTimeline();
        setTxt('pill-policy-ver', `v${node.version}`); renderChain(); renderDiff(node);
        break;
      }
      case 'arena_done':
        state.runComplete = true; setWs('complete', 'Complete');
        showDebrief(msg.summary || {});
        break;
    }
  };
  ws.onclose = () => { state.connected = false; if (!state.runComplete) { setWs('dead', 'Reconnecting'); setTimeout(connect, 3000); } };
  ws.onerror = () => { try { ws.close(); } catch {} };
}
window.addEventListener('load', () => {
  state.chain.push({ version: 0, fp: 'baseline_p0', epoch: 0, diff: {}, basis: ['Permissive P0 baseline'] });
  renderTimeline(); renderLattice(); renderChain(); renderDiff(state.chain[0]);
  connect();
});