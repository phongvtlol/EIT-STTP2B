// View 3D — giao diện mới (phương án B). Reads ONLY the data contract:
//   /data/config.json          platforms, decks, layers (project 3d.json over the company template)
//   /kinds/support.json        kind profile: steps, states (colours), groups
//   /data/<PLAT>/status.json   status3d: cut, rows by tag, link model object -> tags (engine/modules/view3d/status.py)
//   /data/<PLAT>/pack/*        eit-twin-pack-2 (engine/modules/view3d/pack_nwd.py)
// Nothing about one project is written here.
// Two modes, same page: local preview (engine/ui2/serve3d.py, plain JSON on 127.0.0.1) and the encrypted site
// (engine/modules/view3d/build_site.py: <meta name="eit-site">, login -> keys.json slot -> AES-GCM files).
// Paths are relative so the site also works under https://<user>.github.io/<repo>/.
import * as THREE from '../vendor/three.module.js';
import { OrbitControls } from '../vendor/OrbitControls.js';

const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const n0 = (v) => Number(v || 0).toLocaleString('en');
const pct = (a, b) => (b ? Math.round((a / b) * 100) : 0) + '%';
const fmtD = (d) => (d ? new Date(d + 'T00:00:00').toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' }) : '');
async function getJSON(u) { const r = await fetch(u); if (!r.ok) throw Error(u + ' ' + r.status); return r.json(); }

// ------------------------------------------------------------------ data source (local preview | encrypted site)
const SITE = !!document.querySelector('meta[name="eit-site"]');
const ub64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const SRC = {
  blob: null, key: null,
  async config() { return SITE ? this.blob.config : getJSON('data/config.json'); },
  async kind(id) { return SITE ? this.blob.kinds[id] : getJSON(`kinds/${id}.json`); },
  async status(p) { return SITE ? this.blob.plats[p].status : getJSON(`data/${p}/status.json`); },
  async manifest(p) { return SITE ? this.blob.plats[p].manifest : getJSON(`data/${p}/pack/manifest.json`); },
  chunk(p, f) {                                   // what the worker fetches; encrypted in site mode
    const abs = (u) => new URL(u, document.baseURI).href;   // a worker resolves relative URLs from ITS script folder
    if (!SITE) return { url: abs(`data/${p}/pack/${f}`) };
    const path = this.blob.plats[p].chunks[f];
    return { url: abs(path), key: this.key, aad: path.split('/').pop().replace('.bin', '') };
  },
};
async function openSealed(path, keyRaw) {        // MAGIC 'EITS1' + iv 12 + AES-GCM(ct, aad = file name) -> gunzip -> JSON
  const r = await fetch(path); if (!r.ok) throw Error(path + ' ' + r.status);
  const b = new Uint8Array(await r.arrayBuffer());
  const key = await crypto.subtle.importKey('raw', keyRaw, 'AES-GCM', false, ['decrypt']);
  const name = path.split('/').pop().replace('.bin', '');
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(5, 17), additionalData: new TextEncoder().encode(name) }, key, b.slice(17));
  return new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream('gzip'))).json();
}
async function unlock(user, pass) {             // keys.json slot of this account -> its projects + keys
  const K = await getJSON('keys.json');
  const id = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('eit3d|' + user.trim().toLowerCase()))))
    .map((x) => x.toString(16).padStart(2, '0')).join('').slice(0, 32);
  const slot = K.slots[id];
  if (!slot) throw Error('bad');
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: ub64(slot.s), iterations: K.it }, base, 256);
  const kek = await crypto.subtle.importKey('raw', bits, 'AES-GCM', false, ['decrypt']);
  try {
    const inner = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: ub64(slot.iv) }, kek, ub64(slot.ct));
    return JSON.parse(new TextDecoder().decode(inner));
  } catch { throw Error('bad'); }
}
function login() {
  return new Promise((done) => {
    $('#login').hidden = false; $('#lgUser').focus();
    $('#loginForm').onsubmit = async (e) => {
      e.preventDefault();
      $('#lgBtn').disabled = true; $('#lgMsg').textContent = 'Đang kiểm tra…';
      try {
        const acc = await unlock($('#lgUser').value, $('#lgPass').value);
        if (!acc.projects.length) throw Error('none');
        $('#lgPass').value = '';
        $('#login').hidden = true; done(acc);
      } catch (err) {
        $('#lgMsg').textContent = err.message === 'none' ? 'Tài khoản chưa được cấp dự án nào.' : 'Sai tên đăng nhập hoặc mật khẩu.';
      } finally { $('#lgBtn').disabled = false; }
    };
  });
}

const S = {
  cfg: null, kind: null, st: null, man: null, plat: null, cut: '',
  chunks: [], objs: [], byId: {}, deck: null, layerOn: {}, focus: null, sel: null, stateIdx: {},
};
const GHOST = new THREE.Color('#EEF2F7'), SELC = new THREE.Color('#EC4899');

// ------------------------------------------------------------------ three.js
const cv = $('#cv');
const renderer = new THREE.WebGLRenderer({ canvas: cv, antialias: true, alpha: true, preserveDrawingBuffer: true });
renderer.setClearColor(0x000000, 0);          // transparent: the viewer's light-blue background shows through
renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
const scene = new THREE.Scene();
const camera = new THREE.PerspectiveCamera(45, 1, 0.1, 20000);
const controls = new OrbitControls(camera, cv);
controls.enableDamping = true; controls.dampingFactor = 0.12; controls.screenSpacePanning = true;
scene.add(new THREE.HemisphereLight(0xffffff, 0xb8c4d6, 1.15));
const sun = new THREE.DirectionalLight(0xffffff, 1.1); sun.position.set(1, 2, 1.4); scene.add(sun);
const world = new THREE.Group(); scene.add(world);
let box = new THREE.Box3(), dirty = true;

function resize() {
  const w = cv.clientWidth, h = cv.clientHeight;
  if (!w || !h) return;
  renderer.setSize(w, h, false); camera.aspect = w / h; camera.updateProjectionMatrix(); dirty = true;
}
new ResizeObserver(resize).observe(cv);
controls.addEventListener('change', () => (dirty = true));
(function loop() { requestAnimationFrame(loop); if (controls.update() || dirty) { renderer.render(scene, camera); dirty = false; } })();

function view(kind, b = box) {
  if (b.isEmpty()) return;
  const c = b.getCenter(new THREE.Vector3()), r = b.getSize(new THREE.Vector3()).length() / 2 || 1;
  const dir = { iso: [0.8, 0.6, 1], top: [0, 1, 0.001], front: [0, 0.08, 1], side: [1, 0.08, 0], fit: null }[kind] ||
    camera.position.clone().sub(controls.target).normalize().toArray();
  const d = new THREE.Vector3(...(dir || camera.position.clone().sub(controls.target).normalize().toArray())).normalize();
  const dist = r / Math.sin((camera.fov * Math.PI) / 360) * 1.05;
  controls.target.copy(c); camera.position.copy(c).addScaledVector(d, dist);
  camera.near = Math.max(0.05, dist / 2000); camera.far = dist * 20; camera.updateProjectionMatrix();
  controls.update(); dirty = true;
}

// ------------------------------------------------------------------ status (kind profile, no project words)
function stateOfRow(row) {
  const k = S.kind, off = S.st.kinds.support.cols.length;
  let last = -1;
  k.steps.forEach((s, i) => { const d = row[off + i]; if (d && d <= S.cut) last = i; });
  if (last < 0) return 'todo';
  const sid = k.steps[last].id;
  return (k.states.find((x) => (x.from || []).includes(sid)) || { id: 'todo' }).id;
}
function computeStates() {
  const rows = S.st.kinds.support.rows, rank = S.stateIdx;
  for (const o of S.objs) {
    if (!o.sup) { o.state = null; continue; }
    const tags = S.st.link[o.id] || [];
    if (!tags.length) { o.state = 'missing'; continue; }
    o.state = tags.map((t) => stateOfRow(rows[t])).sort((a, b) => rank[a] - rank[b])[0];   // least advanced wins
  }
}
const colorOf = (st) => S.colors[st] || S.neutral;

function paint() {
  for (const ch of S.chunks) {
    if (!ch.colors) continue;
    const a = ch.colors.array;
    for (const o of ch.objs) {
      let c = colorOf(o.state);
      if (S.period && !o.changed) c = T.only ? GHOST : c.clone().lerp(GHOST, 0.55);   // 4D: what changed in the period stands out
      if (S.focus && o.state !== S.focus) c = GHOST;
      if (S.sel === o) c = SELC;
      const r = c.r * 255, g = c.g * 255, b = c.b * 255;
      for (let v = o.v0 * 3, e = (o.v0 + o.nv) * 3; v < e; v += 3) { a[v] = r; a[v + 1] = g; a[v + 2] = b; }
    }
    ch.colors.needsUpdate = true;
  }
  dirty = true;
}

// ------------------------------------------------------------------ loading
const workers = Array.from({ length: Math.min(4, navigator.hardwareConcurrency || 2) }, () => new Worker(new URL('./decode.worker.js', import.meta.url)));
let wq = 0;
function decode(ch) {
  return new Promise((ok, bad) => {
    const w = workers[wq++ % workers.length], id = ch.f;
    const on = ({ data }) => { if (data.id !== id) return; w.removeEventListener('message', on); data.error ? bad(Error(data.error)) : ok(data); };
    w.addEventListener('message', on);
    w.postMessage({ id, ...SRC.chunk(S.plat, ch.f), nv: ch.nv, ni: ch.ni, enc: ch.enc, min: ch.min, scale: ch.scale, objs: ch.table });
  });
}
async function loadChunk(ch) {
  if (ch.mesh || ch.loading) return ch.loading;
  ch.loading = (async () => {
    const d = await decode(ch);
    const g = new THREE.BufferGeometry();
    g.setAttribute('position', new THREE.BufferAttribute(d.pos, 3));
    g.setAttribute('normal', new THREE.BufferAttribute(d.nrm, 3));
    g.setIndex(new THREE.BufferAttribute(d.idx, 1));
    g.computeBoundingBox(); g.computeBoundingSphere();
    let mat;
    if (ch.pick) {
      ch.colors = new THREE.BufferAttribute(new Uint8Array(ch.nv * 3), 3, true);
      g.setAttribute('color', ch.colors);
      mat = new THREE.MeshLambertMaterial({ vertexColors: true });
    } else {
      const L = ch.ly;
      mat = new THREE.MeshLambertMaterial({ color: L.color, transparent: L.opacity < 1, opacity: L.opacity, depthWrite: L.opacity >= 1 });
    }
    ch.mesh = new THREE.Mesh(g, mat); ch.mesh.userData.ch = ch; ch.mesh.renderOrder = ch.pick ? 0 : 1;
    world.add(ch.mesh); ch.geo = g;
    showChunks();
    if (ch.pick) paint();
  })();
  return ch.loading;
}

async function openPlatform(plat) {
  S.plat = plat; S.sel = null; S.focus = null; S.deck = null;
  for (const ch of S.chunks) if (ch.mesh) { world.remove(ch.mesh); ch.geo.dispose(); }
  $('#load').classList.remove('done');
  [S.st, S.man] = await Promise.all([SRC.status(plat), SRC.manifest(plat)]);
  S.cut = S.st.cut; $('#cut').value = S.cut; $('#cut').max = S.st.cut;
  const items = Object.fromEntries(S.man.items.map((it) => [it.id, it]));
  const L = Object.fromEntries(S.man.layers.map((l) => [l.id, l]));
  S.layerOn = Object.fromEntries(S.man.layers.map((l) => [l.id, !!l.on]));
  S.objs = []; S.byId = {};
  S.chunks = S.man.chunks.map((c) => {
    const ly = L[c.layer] || { color: '#94A3B8', opacity: 0.2, pick: 'no' };
    const ch = { ...c, ly, pick: ly.pick === 'tag', table: c.objs, objs: [] };    // table = pack rows for the worker, objs = picked objects
    if (ch.pick) for (const [id, , v0, nv, i0, ni] of c.objs) {
      if (!id) continue;
      const it = items[id] || {};
      // a support = model group of the kind, OR any object linked to a Support row (lighting / MCT supports sit in other groups)
      const sup = S.kind.groups.includes(it.group) || !!(S.st.link[id] || []).length;
      const o = { id, tag: it.tag || id, group: it.group, deck: it.deck || c.deck, ch, v0, nv, i0, ni, sup };
      ch.objs.push(o); S.objs.push(o); S.byId[id] = o;
    }
    ch.objs.sort((a, b) => a.i0 - b.i0);
    return ch;
  });
  // whole model box from chunk boxes (before any chunk loads) -> first camera
  box = new THREE.Box3();
  for (const c of S.chunks) {
    const lo = new THREE.Vector3(...c.min), hi = lo.clone().add(new THREE.Vector3(...c.scale).multiplyScalar(65535));
    if (S.layerOn[c.layer]) box.union(new THREE.Box3(lo, hi));
  }
  view('iso');
  S.period = null; computeStates(); renderAll();
  buildFrames(); T.i = T.frames.length - 1; renderPlayer();
  const todo = S.chunks.filter((c) => S.layerOn[c.layer]).sort((a, b) => (b.pick - a.pick) || a.bytes - b.bytes);
  let done = 0;
  const tick = () => { $('#loadBar').style.width = pct(done, todo.length); $('#loadTxt').textContent = `Đang tải ${done} / ${todo.length} khối (${(todo.reduce((s, c) => s + c.bytes, 0) / 1e6).toFixed(1)} MB)`; };
  tick();
  await Promise.all(todo.map((c) => loadChunk(c).then(() => { done++; tick(); })));
  box = robustBox(); view('iso');
  $('#load').classList.add('done');
}

// camera box = 1st..99th percentile of the loaded vertices per axis: a few far-away objects (laydown, survey marks)
// would otherwise make "fit" show the platform tiny
function robustBox() {
  const xs = [[], [], []];
  const meshes = S.chunks.filter((c) => c.mesh && c.mesh.visible);
  const total = meshes.reduce((s, c) => s + c.nv, 0), step = Math.max(1, Math.floor(total / 150000));
  for (const c of meshes) {
    const p = c.geo.attributes.position.array;
    for (let v = 0; v < c.nv; v += step) for (let k = 0; k < 3; k++) xs[k].push(p[v * 3 + k]);
  }
  if (!xs[0].length) return box;
  const q = (a, f) => a[Math.min(a.length - 1, Math.floor(a.length * f))];
  const lo = [], hi = [];
  for (let k = 0; k < 3; k++) { xs[k].sort((a, b) => a - b); lo.push(q(xs[k], 0.01)); hi.push(q(xs[k], 0.99)); }
  return new THREE.Box3(new THREE.Vector3(...lo), new THREE.Vector3(...hi));
}

// ------------------------------------------------------------------ filters
function showChunks() {
  for (const ch of S.chunks) if (ch.mesh) ch.mesh.visible = !!S.layerOn[ch.layer] && (!S.deck || !ch.deck || ch.deck === S.deck);
  dirty = true;
}
const inView = (o) => !S.deck || o.deck === S.deck;

// ------------------------------------------------------------------ picking
const ray = new THREE.Raycaster(), ptr = new THREE.Vector2();
function pickAt(ev) {
  const r = cv.getBoundingClientRect();
  ptr.set(((ev.clientX - r.left) / r.width) * 2 - 1, -((ev.clientY - r.top) / r.height) * 2 + 1);
  ray.setFromCamera(ptr, camera);
  const meshes = S.chunks.filter((c) => c.pick && c.mesh && c.mesh.visible).map((c) => c.mesh);
  const hit = ray.intersectObjects(meshes, false)[0];
  if (!hit) return null;
  const ch = hit.object.userData.ch, i = hit.faceIndex * 3;
  let lo = 0, hi = ch.objs.length - 1;                       // binary search: object whose index range holds i
  while (lo <= hi) { const m = (lo + hi) >> 1, o = ch.objs[m]; if (i < o.i0) hi = m - 1; else if (i >= o.i0 + o.ni) lo = m + 1; else return o; }
  return null;
}
let down = null;
cv.addEventListener('pointerdown', (e) => (down = [e.clientX, e.clientY]));
cv.addEventListener('pointerup', (e) => {
  if (!down || Math.hypot(e.clientX - down[0], e.clientY - down[1]) > 5) return;
  select(pickAt(e));
});
cv.addEventListener('dblclick', (e) => { const o = pickAt(e); if (o) { select(o); fly(o); } else view('fit'); });
addEventListener('keydown', (e) => { if (e.target.tagName === 'INPUT') return; if (e.key === 'Home') view('fit'); if (e.key === 'Escape') select(null); if (e.key === 'f' && S.sel) fly(S.sel); });

function objBox(o) {
  const p = o.ch.geo.attributes.position.array, b = new THREE.Box3(), v = new THREE.Vector3();
  for (let k = o.v0; k < o.v0 + o.nv; k++) b.expandByPoint(v.set(p[k * 3], p[k * 3 + 1], p[k * 3 + 2]));
  return b;
}
function fly(o) { if (o.ch.geo) { const b = objBox(o); b.expandByScalar(Math.max(1.5, b.getSize(new THREE.Vector3()).length())); view(null, b); } }

function select(o) {
  S.sel = o || null; paint(); renderSel();
}

// ------------------------------------------------------------------ side panel + KPIs
function counts() {
  const c = Object.fromEntries(S.kind.states.map((s) => [s.id, 0]));
  let sup = 0;
  for (const o of S.objs) if (o.sup && inView(o)) { sup++; c[o.state]++; }
  return { c, sup };
}
function renderKpis() {
  const { c, sup } = counts(), linked = sup - c.missing;
  const atLeast = (id) => S.kind.states.slice(S.stateIdx[id]).reduce((s, x) => s + (c[x.id] || 0), 0);
  const tags = Object.keys(S.st.kinds.support.rows).length;
  const used = new Set(Object.values(S.st.link).flat()).size;
  $('#kpis').innerHTML = `
    <div class="first"><div class="small muted">Đã lắp đặt</div><div class="v">${pct(c.inst, linked)}</div><div class="small muted">${n0(c.inst)} / ${n0(linked)} support có dữ liệu</div></div>
    <div><div class="small muted">Đã chế tạo trở lên</div><div class="v">${pct(atLeast('fab'), linked)}</div><div class="small muted">${n0(atLeast('fab'))} support</div></div>
    <div><div class="small muted">Support trong model</div><div class="v">${n0(sup)}</div><div class="small muted">${S.deck ? 'deck ' + esc(S.deck) : 'tất cả deck'}</div></div>
    <div><div class="small muted">Tag Excel có trong model</div><div class="v">${pct(used, tags)}</div><div class="small muted">${n0(used)} / ${n0(tags)} tag</div></div>
    <div><div class="small muted">Object chưa có dữ liệu</div><div class="v">${n0(c.missing)}</div><div class="small muted">không có trong file Support</div></div>`;
}
function renderLegend() {
  const { c, sup } = counts();
  $('#legNote').textContent = `${n0(sup)} object · cắt ${fmtD(S.cut)}`;
  $('#legend').innerHTML = [...S.kind.states].reverse().map((s) => `
    <div class="leg ${S.focus === s.id ? 'on' : ''} ${S.focus && S.focus !== s.id ? 'dim' : ''}" data-s="${s.id}">
      <i style="background:${s.color}"></i><span>${esc(s.label)}</span>
      <span class="bar"><s style="width:${sup ? (c[s.id] / sup) * 100 : 0}%;background:${s.color}"></s></span><b>${n0(c[s.id])}</b></div>`).join('');
  $('#legAll').hidden = !S.focus;
}
function renderDecks() {
  const order = (S.cfg.decks || []).map((d) => d.code), lab = Object.fromEntries((S.cfg.decks || []).map((d) => [d.code, d.label]));
  const decks = [...new Set(S.objs.filter((o) => o.sup).map((o) => o.deck).filter(Boolean))].sort((a, b) => (order.indexOf(a) + 99 * (order.indexOf(a) < 0)) - (order.indexOf(b) + 99 * (order.indexOf(b) < 0)));
  const row = (d, list) => {
    const n = list.length, inst = list.filter((o) => o.state === 'inst').length, miss = list.filter((o) => o.state === 'missing').length;
    const fab = list.filter((o) => S.stateIdx[o.state] >= S.stateIdx.fab).length;
    return [n, fab, inst, miss];
  };
  const all = row(null, S.objs.filter((o) => o.sup));
  $('#byDeck').innerHTML = `<tr><th>Deck</th><th>Support</th><th>Chế tạo+</th><th>Lắp đặt</th><th>Thiếu dữ liệu</th></tr>
    <tr class="row tot ${S.deck ? '' : 'on'}" data-d=""><td>Tất cả</td>${all.map((x) => `<td>${n0(x)}</td>`).join('')}</tr>` +
    decks.map((d) => `<tr class="row ${S.deck === d ? 'on' : ''}" data-d="${esc(d)}" title="${esc(lab[d] || d)}"><td>${esc(d)}</td>${row(d, S.objs.filter((o) => o.sup && o.deck === d)).map((x) => `<td>${n0(x)}</td>`).join('')}</tr>`).join('');
  $('#decks').innerHTML = `<div class="tgrp">${['', ...decks].map((d) => `<button data-d="${esc(d)}" class="${(S.deck || '') === d ? 'on' : ''}" title="${esc(lab[d] || '')}">${d ? esc(d) : 'Tất cả deck'}</button>`).join('')}</div>`;
}
function renderLayers() {
  $('#layers').innerHTML = S.man.layers.map((l) => `<button data-l="${l.id}" class="${S.layerOn[l.id] ? 'on' : ''}">${esc(l.label)}</button>`).join('');
}
function renderSel() {
  const o = S.sel, b = $('#selBox');
  if (!o) { b.hidden = true; return; }
  const st = S.kind.states.find((s) => s.id === o.state);
  const tags = S.st.link[o.id] || [], rows = S.st.kinds.support.rows, off = S.st.kinds.support.cols.length;
  let html = `<h3 class="sel">${esc(o.tag)}<button class="x" id="selX" title="Đóng (Esc)">×</button></h3>
    <div>${st ? `<span class="chip"><i style="background:${st.color}"></i>${esc(st.label)}</span>` : `<span class="chip">${esc(o.group || 'object')}</span>`}
    <span class="small muted">· deck ${esc(o.deck || '—')} · ${esc(o.group || '')}</span></div>`;
  for (const t of tags) {
    const r = rows[t];
    html += `<div class="kv"><span>Tag Excel</span><b>${esc(t)}</b><span>Vị trí</span><span>${esc(r[1]) || '—'}</span>
      <span>Bản vẽ</span><span>${esc(r[2]) || '—'}</span><span>SL / kg</span><span>${r[3] ?? '—'} / ${r[4] ?? '—'}</span>
      ${r[5] ? `<span>Ghi chú</span><span>${esc(r[5])}</span>` : ''}<span>File</span><span class="small">${esc(r[0])}</span></div>
      <div class="steps">${S.kind.steps.map((s, i) => { const d = r[off + i], ok = d && d <= S.cut; return `<div class="${ok ? 'done' : ''}"><span>${ok ? '✓ ' : ''}${esc(s.label)}</span><span>${fmtD(d) || '—'}</span></div>`; }).join('')}</div>`;
  }
  if (o.sup && !tags.length) html += `<p class="small muted">Object này không có dòng nào trong file Support (tên trong model: <b>${esc(o.tag)}</b>). Bổ sung tag vào file Support hoặc đặt tên object theo tag.</p>`;
  html += `<div style="margin-top:10px;display:flex;gap:12px"><button class="link" id="selFly">Lấy nét (F)</button></div>`;
  b.innerHTML = html; b.hidden = false;
  $('#selX').onclick = () => select(null);
  $('#selFly').onclick = () => fly(o);
}
function renderAll() { renderKpis(); renderLegend(); renderDecks(); renderLayers(); renderSel(); renderChip(); }

// ------------------------------------------------------------------ events
$('#views').onclick = (e) => { const v = e.target.dataset.v; if (v) view(v); };
$('#layers').onclick = (e) => {
  const id = e.target.dataset.l; if (!id) return;
  S.layerOn[id] = !S.layerOn[id]; renderLayers(); showChunks();
  if (S.layerOn[id]) S.chunks.filter((c) => c.layer === id).forEach(loadChunk);
};
const setDeck = (d) => { S.deck = d || null; showChunks(); box = robustBox(); view('fit'); renderAll(); };   // camera frames the deck shown
$('#decks').onclick = (e) => { if ('d' in e.target.dataset) setDeck(e.target.dataset.d); };
$('#byDeck').onclick = (e) => { const tr = e.target.closest('tr.row'); if (tr) setDeck(tr.dataset.d); };
$('#legend').onclick = (e) => { const r = e.target.closest('.leg'); if (!r) return; S.focus = S.focus === r.dataset.s ? null : r.dataset.s; paint(); renderLegend(); };
$('#legAll').onclick = () => { S.focus = null; paint(); renderLegend(); };
$('#cut').onchange = (e) => {
  const v = e.target.value; if (!v) return;
  const i = T.frames.findIndex((f) => f.a <= v && v <= f.b);
  if (i >= 0) goFrame(i); else { S.period = null; S.cut = v; computeStates(); paint(); renderAll(); }
};
$('#find').onkeydown = (e) => {
  if (e.key !== 'Enter') return;
  const q = e.target.value.trim().toUpperCase().replace(/\s+/g, '');
  if (!q) return;
  const hit = S.objs.find((o) => o.tag.toUpperCase() === q || (S.st.link[o.id] || []).includes(q)) ||
              S.objs.find((o) => o.tag.toUpperCase().includes(q) || (S.st.link[o.id] || []).some((t) => t.includes(q)));
  $('#findMsg').textContent = hit ? '' : (S.st.kinds.support.rows[q] ? 'Tag có trong Excel nhưng không có object trong model.' : 'Không tìm thấy.');
  if (hit) { if (S.deck && hit.deck !== S.deck) setDeck(null); select(hit); fly(hit); }
};

// ------------------------------------------------------------------ 4D playback
// A frame = one ISO week (Mon..Sun, last one ends at the data cut) or one day (last 30 days). Showing a frame = states
// with cut = its last day; objects with any step date inside the frame are "changed" and stand out.
const DAY = 864e5;
const s2t = (s) => Date.parse(s + 'T00:00:00Z'), t2s = (t) => new Date(t).toISOString().slice(0, 10);
const mondayOf = (s) => t2s(s2t(s) - ((new Date(s2t(s)).getUTCDay() + 6) % 7) * DAY);
function isoWeek(s) {
  const d = new Date(s2t(s)), th = new Date(d.getTime() + (3 - ((d.getUTCDay() + 6) % 7)) * DAY);
  const j4 = new Date(Date.UTC(th.getUTCFullYear(), 0, 4));
  return 1 + Math.round(((th - j4) / DAY - 3 + ((j4.getUTCDay() + 6) % 7)) / 7);
}
const fmtShort = (s) => new Date(s2t(s)).toLocaleDateString('en-GB', { day: '2-digit', month: 'short', timeZone: 'UTC' });
const T = { mode: 'week', frames: [], i: 0, timer: null, speed: 1, only: false };
const INSTALL_STEPS = new Set(['ifit', 'inst']);

function objEvents(o) {                 // [[date, 'fab' | 'inst'], ...] of every Support row linked to the object
  if (o.ev) return o.ev;
  const rows = S.st.kinds.support.rows, off = S.st.kinds.support.cols.length;
  o.ev = [];
  for (const t of S.st.link[o.id] || []) S.kind.steps.forEach((s, k) => { const d = rows[t][off + k]; if (d) o.ev.push([d, INSTALL_STEPS.has(s.id) ? 'inst' : 'fab']); });
  return o.ev;
}
function buildFrames() {
  const end = S.st.cut, evs = S.objs.filter((o) => o.sup).flatMap(objEvents);
  const first = evs.length ? evs.reduce((m, e) => (e[0] < m ? e[0] : m), end) : end;
  const F = [];
  if (T.mode === 'week') for (let t = s2t(mondayOf(first)); t <= s2t(end); t += 7 * DAY) F.push({ a: t2s(t), b: t2s(Math.min(t + 6 * DAY, s2t(end))) });
  else for (let t = s2t(end) - 29 * DAY; t <= s2t(end); t += DAY) F.push({ a: t2s(t), b: t2s(t) });
  for (const f of F) { f.fab = 0; f.inst = 0; }
  for (const [d, cat] of evs) { const f = F.find((x) => x.a <= d && d <= x.b); if (f) f[cat]++; }
  T.frames = F;
}
function frameLabel(f) {
  if (T.mode === 'day') return [new Date(s2t(f.a)).toLocaleDateString('en-GB', { weekday: 'short', day: '2-digit', month: 'short', year: 'numeric', timeZone: 'UTC' }), ''];
  const y = f.b.slice(0, 4);
  return [`W${isoWeek(f.a)} · ${fmtShort(f.a)} – ${fmtShort(f.b)} ${y}`, ''];
}
function goFrame(i) {
  T.i = Math.max(0, Math.min(T.frames.length - 1, i));
  const f = T.frames[T.i];
  S.period = [f.a, f.b]; S.cut = f.b; $('#cut').value = f.b;
  computeStates();
  for (const o of S.objs) o.changed = o.sup && objEvents(o).some(([d]) => d >= f.a && d <= f.b);
  paint(); renderAll(); renderPlayer();
}
function renderChip() {                 // counts follow the deck filter, like the legend
  const chg = $('#chg');
  if (!S.period) { chg.hidden = true; return; }
  let n = 0, ni = 0;
  for (const o of S.objs) if (o.changed && inView(o)) { n++; if (objEvents(o).some(([d, c]) => c === 'inst' && d >= S.period[0] && d <= S.period[1])) ni++; }
  chg.hidden = false;
  chg.innerHTML = n ? `<b>+${n0(n)}</b> support đổi trạng thái${ni ? ` · <b>${n0(ni)}</b> có bước lắp đặt` : ''}${S.deck ? ' · deck ' + esc(S.deck) : ''}` : 'Không có thay đổi trong kỳ này';
}
function renderPlayer() {
  const F = T.frames, f = F[T.i];
  if (!f) return;
  const [label] = frameLabel(f);
  $('#plLabel').textContent = label;
  $('#plSub').textContent = S.period ? `${n0(f.fab)} bước chế tạo / sơn · ${n0(f.inst)} bước lắp đặt` : 'Bấm ▶ để phát lại từng ' + (T.mode === 'week' ? 'tuần' : 'ngày');
  const sl = $('#plSlider'); sl.max = F.length - 1; sl.value = T.i;
  const max = Math.max(1, ...F.map((x) => x.fab + x.inst)), W = 1000, H = 30, bw = W / F.length;
  $('#plHist').setAttribute('viewBox', `0 0 ${W} ${H}`);
  $('#plHist').innerHTML = F.map((x, k) => {
    const hf = (x.fab / max) * H, hi = (x.inst / max) * H, xx = k * bw + bw * 0.15, w = bw * 0.7, on = k === T.i && S.period;
    return `<g data-k="${k}" opacity="${on || !S.period ? 1 : 0.55}"><rect x="${k * bw}" y="0" width="${bw}" height="${H}" fill="${on ? '#E2ECFF' : 'transparent'}"/>` +
      `<rect x="${xx}" y="${H - hi}" width="${w}" height="${hi}" fill="#1A5FD6"/><rect x="${xx}" y="${H - hi - hf}" width="${w}" height="${hf}" fill="#F59E0B"/>` +
      `<title>${frameLabel(x)[0]}: ${x.fab} chế tạo / sơn · ${x.inst} lắp đặt</title></g>`;
  }).join('');
  const every = Math.max(1, Math.ceil(F.length / 7));
  $('#plTicks').innerHTML = F.map((x, k) => (k % every === 0 || k === F.length - 1) && (k === F.length - 1 || F.length - 1 - k >= every / 2)
    ? `<span style="left:${((k + 0.5) / F.length) * 100}%">${T.mode === 'week' ? 'W' + isoWeek(x.a) : fmtShort(x.a)}</span>` : '').join('');
  $('#plPlay').textContent = T.timer ? '⏸' : '▶';
}
function stop() { clearInterval(T.timer); T.timer = null; renderPlayer(); }
function play() {
  if (T.timer) return stop();
  if (!S.period || T.i >= T.frames.length - 1) goFrame(0);
  T.timer = setInterval(() => (T.i >= T.frames.length - 1 ? stop() : goFrame(T.i + 1)), 900 / T.speed);
  renderPlayer();
}
$('#plPlay').onclick = play;
$('#plPrev').onclick = () => { stop(); goFrame(S.period ? T.i - 1 : T.frames.length - 1); };
$('#plNext').onclick = () => { stop(); goFrame(S.period ? T.i + 1 : T.frames.length - 1); };
$('#plSlider').oninput = (e) => { const k = +e.target.value; stop(); goFrame(k); };   // read first: stop() redraws the slider
$('#plHist').onclick = (e) => { const g = e.target.closest('g'); if (g) { stop(); goFrame(+g.dataset.k); } };
$('#plOnly').onchange = (e) => { T.only = e.target.checked; paint(); };
$('#plMode').onclick = (e) => {
  const m = e.target.dataset.m; if (!m || m === T.mode) return;
  stop(); T.mode = m; [...$('#plMode').children].forEach((b) => b.classList.toggle('on', b.dataset.m === m));
  const keep = S.cut; buildFrames();
  const i = T.frames.findIndex((f) => f.a <= keep && keep <= f.b);
  if (S.period) goFrame(i >= 0 ? i : T.frames.length - 1); else { T.i = T.frames.length - 1; renderPlayer(); }
};
$('#plSpeed').onclick = (e) => {
  const s = +e.target.dataset.s; if (!s) return;
  T.speed = s; [...$('#plSpeed').children].forEach((b) => b.classList.toggle('on', +b.dataset.s === s));
  if (T.timer) { stop(); play(); }
};
addEventListener('keydown', (e) => { if (e.code === 'Space' && e.target.tagName !== 'INPUT') { e.preventDefault(); play(); } });

// ------------------------------------------------------------------ boot
(async () => {
  try {
    if (SITE) {
      const acc = await login();
      const p = acc.projects[0];                    // first project of the account (project switch: later)
      $('#load').classList.remove('done'); $('#loadTxt').textContent = 'Đang giải mã dữ liệu…';
      SRC.key = p.k; SRC.blob = await openSealed(p.d, ub64(p.k));
      $('#projName').textContent = SRC.blob.name;
      $('#logout').hidden = false; $('#logout').onclick = () => location.reload();   // keys live in memory only
    }
    S.cfg = await SRC.config();
    S.kind = await SRC.kind('support');
    S.colors = Object.fromEntries(S.kind.states.map((s) => [s.id, new THREE.Color(s.color)]));
    S.neutral = new THREE.Color(S.kind.neutral || '#CBD5E1');
    S.stateIdx = Object.fromEntries(S.kind.states.map((s, i) => [s.id, i]));
    $('#projCode').textContent = S.cfg.project; $('#crumb').textContent = `${S.cfg.project} › Mô hình 3D`;
    const plats = S.cfg.platforms.length ? S.cfg.platforms : ['—'];
    $('#platSeg').innerHTML = plats.map((p, i) => `<button class="${i ? '' : 'on'}" data-p="${esc(p)}">${esc(p)}</button>`).join('');
    $('#platSeg').onclick = (e) => { const p = e.target.dataset.p; if (!p || p === S.plat) return; [...$('#platSeg').children].forEach((b) => b.classList.toggle('on', b.dataset.p === p)); openPlatform(p); };
    resize();
    await openPlatform(plats[0]);
  } catch (err) {
    $('#loadTxt').textContent = 'Lỗi: ' + err.message; console.error(err);
  }
})();
window.__v3d = S; window.__v3dT = T;   // for checks in the console
