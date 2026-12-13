// PYRAX · interfaz (hito 0.1). Solo muestra datos reales de la API; sin datos => estados vacíos.
const $ = (s) => document.querySelector(s);
const esc = (t) => String(t ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const state = { target: null, data: null, kids: new Map(), byId: new Map(), open: new Set(), sel: null, q: "", loadedMs: null, log: [] };

const NAV = ["Inicio", "Explorador", "Análisis Estático", "Análisis Dinámico", "Correlación", "Hallazgos", "Reportes", "Configuración"];
const TABS = [["Estructura", 0.1], ["Análisis estático", 0.2], ["Traza dinámica", 0.3], ["Correlación", 0.4], ["Evidencias", 0.5]];
const MTABS = ["Monitor de Ejecución", "Consola", "Resultados", "Gráficos"];
let tab = 0, mtab = 1, nav = 1;

function log(msg) { state.log.push(`${new Date().toLocaleTimeString()}  ${msg}`); if (mtab === 1) renderMonitor(); }
async function api(path) {
  const t0 = performance.now();
  const r = await fetch(path);
  const j = await r.json();
  log(`GET ${path} -> ${r.status} (${Math.round(performance.now() - t0)} ms)`);
  if (!r.ok) throw new Error(j.error || r.status);
  return j;
}

function renderChrome() {
  $("#side").innerHTML = NAV.map((n, i) => `<button class="${i === nav ? "on" : ""}" data-i="${i}">${n}</button>`).join("");
  $("#tabs").innerHTML = TABS.map(([n], i) => `<button class="${i === tab ? "on" : ""}" data-i="${i}">${n}</button>`).join("");
  $("#mtabs").innerHTML = MTABS.map((n, i) => `<button class="${i === mtab ? "on" : ""}" data-i="${i}">${n}</button>`).join("");
  const structure = tab === 0 && [0, 1].includes(nav);
  $("#view-structure").hidden = !structure;
  $("#view-pending").hidden = structure;
  if (!structure) {
    const name = tab !== 0 ? TABS[tab][0] : NAV[nav];
    const ms = tab !== 0 ? TABS[tab][1] : { 2: 0.2, 3: 0.3, 4: 0.4, 5: 0.5, 6: 0.6, 7: 0.6 }[nav];
    $("#view-pending").innerHTML = `<h2>${esc(name)}</h2><p>Sin ejecutar. Esta función llega en el hito ${ms}; hasta entonces no se muestran datos.</p>`;
  }
}
$("#side").onclick = (e) => { const b = e.target.closest("button"); if (b) { nav = +b.dataset.i; tab = nav === 2 ? 1 : nav === 3 ? 2 : nav === 4 ? 3 : 0; renderChrome(); } };
$("#tabs").onclick = (e) => { const b = e.target.closest("button"); if (b) { tab = +b.dataset.i; if (tab === 0) nav = 1; renderChrome(); } };
$("#mtabs").onclick = (e) => { const b = e.target.closest("button"); if (b) { mtab = +b.dataset.i; renderChrome(); renderMonitor(); } };

function renderMonitor() {
  const el = $("#mbody");
  if (mtab === 1) { el.innerHTML = state.log.map((l) => `<div class="l">${esc(l)}</div>`).join("") || "Sin actividad."; el.scrollTop = el.scrollHeight; }
  else el.innerHTML = `<div>Sin ejecutar — el análisis dinámico llega en el hito 0.3. No hay eventos reales que mostrar.</div>`;
}

function index(data) {
  state.kids = new Map(); state.byId = new Map();
  for (const s of data.symbols) {
    state.byId.set(s.symbol_id, s);
    const p = s.parent_id || "";
    if (!state.kids.has(p)) state.kids.set(p, []);
    state.kids.get(p).push(s);
  }
}

function matches() {
  const q = state.q.toLowerCase();
  if (!q) return null;
  const hit = new Set(), show = new Set();
  let n = 0;
  for (const s of state.data.symbols) {
    if (s.qualified_name.toLowerCase().includes(q) && n < 300) {
      n++; hit.add(s.symbol_id);
      for (let c = s; c; c = state.byId.get(c.parent_id)) show.add(c.symbol_id);
    }
  }
  return { hit, show, n };
}

function renderTree() {
  const m = matches();
  const out = [];
  const walk = (parent, depth) => {
    for (const s of state.kids.get(parent) || []) {
      if (m && !m.show.has(s.symbol_id)) continue;
      const has = (state.kids.get(s.symbol_id) || []).length > 0;
      const open = m ? has : state.open.has(s.symbol_id);
      const label = s.qualified_name.split(".").pop().replace(/#\d+$/, "");
      out.push(`<div class="node ${state.sel === s.symbol_id ? "sel" : ""}" role="treeitem" data-id="${esc(s.symbol_id)}" style="padding-left:${depth * 14 + 4}px"><span class="tw">${has ? (open ? "▾" : "▸") : ""}</span><span class="k ${s.kind}">${s.kind}</span>${esc(s.module_id === s.symbol_id ? s.qualified_name.split(".").pop() : label)}</div>`);
      if (has && open) walk(s.symbol_id, depth + 1);
    }
  };
  walk("", 0);
  $("#tree").innerHTML = out.join("") || `<div class="empty">Sin resultados.</div>`;
}
$("#tree").onclick = (e) => {
  const n = e.target.closest(".node"); if (!n) return;
  const id = n.dataset.id;
  if ((state.kids.get(id) || []).length) state.open.has(id) ? state.open.delete(id) : state.open.add(id);
  select(id);
};
$("#search").oninput = (e) => { state.q = e.target.value.trim(); renderTree(); };

async function select(id) {
  state.sel = id; renderTree();
  const s = state.byId.get(id);
  const kids = state.kids.get(id) || [];
  const mod = state.data.modules.find((m) => m.module_id === s.module_id);
  const imports = s.kind === "module" || s.kind === "package" ? mod.imports : [];
  const counts = {}; kids.forEach((k) => (counts[k.kind] = (counts[k.kind] || 0) + 1));
  $("#detail").className = "";
  $("#detail").innerHTML = `
    <div><b>${esc(s.qualified_name)}</b> <span class="badge ${s.confidence < 1 ? "w" : ""}">confianza ${s.confidence}${s.conditional ? " · condicional" : ""}</span></div>
    <dl><dt>Tipo</dt><dd>${esc(s.kind)}${s.is_async ? " (async)" : ""}</dd>
    <dt>Módulo</dt><dd>${esc(s.module_id)}</dd><dt>Archivo</dt><dd>${esc(s.file)}</dd>
    <dt>Líneas</dt><dd>${s.line_start} – ${s.line_end}</dd>
    ${s.signature ? `<dt>Firma</dt><dd><code>${esc(s.name || s.qualified_name.split(".").pop())}${esc(s.signature)}</code></dd>` : ""}
    ${s.bases && s.bases.length ? `<dt>Bases</dt><dd>${esc(s.bases.join(", "))}</dd>` : ""}
    ${s.decorators && s.decorators.length ? `<dt>Decoradores</dt><dd>${esc(s.decorators.join(", "))}</dd>` : ""}
    <dt>Contiene</dt><dd>${Object.entries(counts).map(([k, v]) => `${v} ${k}`).join(", ") || "—"}</dd>
    ${imports.length ? `<dt>Importa</dt><dd>${imports.length} (${esc([...new Set(imports.map((i) => i.module || "."))].slice(0, 12).join(", "))}${imports.length > 12 ? "…" : ""})</dd>` : ""}
    <dt>Llamadas</dt><dd class="empty">sin analizar (hito 0.2)</dd></dl>
    <p>${s.doc ? esc(s.doc) : '<span class="empty">Sin docstring.</span>'}</p>
    ${mod.parse_error ? `<p class="badge w">Error de parseo: ${esc(mod.parse_error)}</p>` : ""}
    <div id="src" class="empty">Cargando fuente…</div>`;
  try {
    const r = await api(`/api/source?target=${encodeURIComponent(state.target)}&symbol_id=${encodeURIComponent(id)}`);
    if (state.sel !== id) return;
    $("#src").className = "";
    $("#src").innerHTML = `<pre>${r.lines.map((l, i) => `${String(r.line_start + i).padStart(5)}  ${esc(l)}`).join("\n")}${r.truncated ? "\n… (truncado)" : ""}</pre>`;
  } catch (err) { $("#src").textContent = "No se pudo leer el fuente: " + err.message; }
}

function renderStatus() {
  const d = state.data;
  const phases = [["Exploración estructural", !!d], ["Análisis estático", false], ["Ejecución dinámica", false], ["Correlación", false], ["Verificación", false]];
  const done = phases.filter((p) => p[1]).length;
  $("#status").innerHTML = `<div>${done} de ${phases.length} fases completadas</div><div class="bar"><b style="width:${(done / phases.length) * 100}%"></b></div>` +
    phases.map(([n, ok]) => `<div class="ph ${ok ? "done" : ""}"><i></i>${n}${ok ? "" : ' <span class="empty">· sin ejecutar</span>'}</div>`).join("") +
    (d ? `<hr style="border-color:#12508a"><dl><dt>Módulos</dt><dd>${d.stats.modules}</dd><dt>Símbolos</dt><dd>${d.stats.symbols}</dd>
    <dt>Python</dt><dd>${esc(d.python.implementation)} ${esc(d.python.version)}</dd><dt>Exploración</dt><dd>${state.loadedMs} ms</dd></dl>
    <details><summary>Limitaciones</summary><ul>${d.limitations.map((l) => `<li>${esc(l)}</li>`).join("")}</ul></details>
    <a href="/api/explore?target=${encodeURIComponent(state.target)}" download="pyrax-${esc(state.target)}.json" style="color:var(--cyan)">Exportar JSON</a>` : "");
}

async function load(target) {
  state.target = target; state.sel = null; state.q = ""; $("#search").value = ""; state.open = new Set();
  $("#detail").className = "empty"; $("#detail").textContent = "Seleccione un elemento del árbol.";
  $("#tree").innerHTML = `<div class="empty">Explorando ${esc(target)}…</div>`;
  const t0 = performance.now();
  try {
    state.data = await api(`/api/explore?target=${encodeURIComponent(target)}`);
    state.loadedMs = Math.round(performance.now() - t0);
    index(state.data);
    (state.kids.get("") || []).forEach((s) => state.open.add(s.symbol_id));
  } catch (e) { state.data = null; $("#tree").innerHTML = `<div class="empty">Error: ${esc(e.message)}</div>`; }
  if (state.data) renderTree();
  renderStatus();
}

(async function init() {
  renderChrome(); renderMonitor(); renderStatus();
  try {
    const h = await api("/api/health");
    $("#sysdot").className = "dot ok"; $("#systext").textContent = "Sistema activo";
    $("#foot").textContent = `PYRAX v${h.pyrax_version} | Modo: Investigación | Entorno: Python ${h.python}`;
    const t = (await api("/api/targets")).targets;
    $("#target").innerHTML = t.map((x) => `<option value="${x.name}" title="${esc(x.reason)}">${x.name}</option>`).join("");
    $("#target").onchange = (e) => load(e.target.value);
    await load(t.some((x) => x.name === "pathlib") ? "pathlib" : t[0].name);
    $("#target").value = state.target;
  } catch (e) { $("#sysdot").className = "dot err"; $("#systext").textContent = "API no disponible"; }
})();
