// PYRAX · interfaz (hitos 0.1 y 0.3). Solo muestra datos reales de la API; sin datos => estados vacíos.
const $ = (s) => document.querySelector(s);
const esc = (t) => String(t ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const LEVEL_COLOR = { critico: "var(--red)", alto: "var(--amber)", medio: "var(--blue)", bajo: "var(--mut)" };
const state = { verify: null, oracles: null, verTarget: "", token: 0, overview: null, target: null, data: null, kids: new Map(), byId: new Map(), open: new Set(), sel: null, q: "", loadedMs: null, log: [], samples: [], lastRun: null };

const NAV = ["Inicio", "Explorador", "Análisis Estático", "Análisis Dinámico", "Correlación", "Hallazgos", "Reportes", "Configuración"];
const TABS = [["Estructura", 0.1], ["Análisis estático", 0.2], ["Traza dinámica", 0.3], ["Correlación", 0.4], ["Oráculos", 0.5]];
const MTABS = ["Monitor de Ejecución", "Consola", "Resultados", "Gráficos"];
let tab = 0, mtab = 1, nav = 1;

function log(msg) { state.log.push(`${new Date().toLocaleTimeString()}  ${msg}`); if (mtab === 1) renderMonitor(); }
async function api(path, opts) {
  const t0 = performance.now();
  const r = await fetch(path, opts);
  const text = await r.text();
  let j;
  try { j = JSON.parse(text); } catch { j = { error: `respuesta no JSON de la API (HTTP ${r.status})` }; }
  log(`${opts && opts.method ? opts.method : "GET"} ${path} -> ${r.status} (${Math.round(performance.now() - t0)} ms)`);
  if (!r.ok) throw new Error(j.error || r.status);
  return j;
}

function viewOf() {
  if (tab === 4) return "oracles";
  if (tab === 2 || nav === 3) return "run";
  if (tab === 1 || nav === 2) return "metrics";
  if (tab === 0 && [0, 1].includes(nav)) return "structure";
  return "pending";
}

// Barras horizontales: una fila por dato, ancho proporcional al máximo del conjunto.
function hbars(rows, unit = "") {
  const max = Math.max(1, ...rows.map((r) => r.v));
  return `<div class="hbars">${rows.map((r) => `<div class="hrow">
      <span class="hl" title="${esc(r.l)}">${esc(r.l)}</span>
      <span class="ht"><i style="width:${(r.v / max * 100).toFixed(1)}%;background:${r.c || "var(--blue)"}"></i></span>
      <b class="hv">${r.v}${unit}</b>
    </div>`).join("")}</div>`;
}

async function renderMetrics() {
  if (!state.overview) {
    $("#kpis").innerHTML = `<div class="empty">Analizando los objetivos…</div>`;
    for (const id of ["#ch-levels", "#ch-targets", "#ch-reach", "#ch-cats", "#ch-top"]) $(id).innerHTML = "";
    try { state.overview = await api("/api/overview"); }
    catch (e) { $("#kpis").innerHTML = `<div class="empty">Error: ${esc(e.message)}</div>`; return; }
  }
  const o = state.overview, t = o.totals, lv = o.by_severity;
  const nf = (n) => n.toLocaleString("es-PY");
  const kpi = (v, l, cls = "") => `<div class="kpi ${cls}"><b>${nf(v)}</b><span>${l}</span></div>`;

  $("#kpis").innerHTML = [
    kpi(t.targets, "objetivos"), kpi(t.modules, "módulos"), kpi(t.functions, "funciones"),
    kpi(t.edges, "aristas"), kpi(t.sinks, "sinks"),
    kpi(t.findings, `candidatos · ${o.distintos.candidatos} distintos`),
    kpi(t.tainted, "con dato del llamador", "warn"),
    kpi(lv.alto, `alto · ${o.distintos.altos_mecanismos} mecanismos`, "warn"),
    kpi(lv.critico, "críticos · solo fallos confirmados", "crit"),
  ].join("");

  const total = Object.values(lv).reduce((a, b) => a + b, 0) || 1;
  $("#ch-levels").innerHTML =
    `<div class="stack">${Object.entries(lv).map(([k, v]) =>
      `<i style="width:${(v / total * 100).toFixed(2)}%;background:${LEVEL_COLOR[k]}" title="${k}: ${v}"></i>`).join("")}</div>
     <div class="legend">${Object.entries(lv).map(([k, v]) =>
      `<span><i style="background:${LEVEL_COLOR[k]}"></i>${k} <b>${v}</b> <em>${(v / total * 100).toFixed(0)}%</em></span>`).join("")}</div>`;

  $("#ch-targets").innerHTML = hbars([...o.targets].sort((a, b) => b.findings - a.findings)
    .map((x) => ({ l: x.name, v: x.findings, c: x.by_severity.critico ? "var(--red)" : "var(--blue)" })));

  $("#ch-reach").innerHTML = hbars([...o.targets].sort((a, b) => b.reach.importers - a.reach.importers)
    .map((x) => ({ l: x.name, v: x.reach.importers, c: x.reach.level === "extendido" ? "var(--cyan)" : "var(--blue)" })));

  $("#ch-cats").innerHTML = hbars(Object.entries(o.by_category).map(([k, v]) => ({ l: k, v, c: "var(--cyan)" })));

  verControls(o);
  renderVerify();          // se pinta aparte: las sondas tardan y no deben frenar el resto

  const maxScore = o.top.length ? o.top[0].score : 1;
  $("#ch-top").innerHTML = `<p class="empty" style="margin:0 0 8px">Una fila por entrada y sink: los alias de la misma llamada y las llamadas repetidas en la misma línea cuentan una vez. Crítico se reserva para un fallo confirmado del intérprete, así que hoy hay ${lv.critico}. La cima es alto: ${o.distintos.altos_mecanismos} mecanismos en ${o.distintos.altos_candidatos} candidatos.</p><table class="tbl"><thead><tr><th>nivel</th><th>cadena</th><th>sink</th><th>objetivo</th><th>prioridad</th></tr></thead><tbody>${
    o.top.map((f) => `<tr>
      <td><span class="pill ${f.severity}">${f.severity}</span></td>
      <td class="mono">${esc(f.path.map((x) => x.split(".").pop()).join(" → "))}${f.tainted ? '<span class="tagd">dato</span>' : ""}${f.via_atributo ? '<span class="tagd">attr</span>' : ""}</td>
      <td class="mono">${esc(f.sink)}</td>
      <td>${esc(f.target)}</td>
      <td><span class="sbar"><i style="width:${(f.score / maxScore * 100).toFixed(0)}%;background:${LEVEL_COLOR[f.severity]}"></i></span><b>${f.score}</b></td>
    </tr>`).join("")}</tbody></table>`;
}

function renderChrome() {
  $("#side").innerHTML = NAV.map((n, i) => `<button class="${i === nav ? "on" : ""}" data-i="${i}">${n}</button>`).join("");
  $("#tabs").innerHTML = TABS.map(([n], i) => `<button class="${i === tab ? "on" : ""}" data-i="${i}">${n}</button>`).join("");
  $("#mtabs").innerHTML = MTABS.map((n, i) => `<button class="${i === mtab ? "on" : ""}" data-i="${i}">${n}</button>`).join("");
  const v = viewOf();
  state.token++;           // invalida cualquier respuesta en vuelo de la vista anterior
  $("#view-structure").hidden = v !== "structure";
  $("#view-run").hidden = v !== "run";
  $("#view-metrics").hidden = v !== "metrics";
  $("#view-oracles").hidden = v !== "oracles";
  $("#view-pending").hidden = v !== "pending";
  if (v === "pending") {
    const name = tab !== 0 ? TABS[tab][0] : NAV[nav];
    const ms = tab !== 0 ? TABS[tab][1] : { 2: 0.2, 4: 0.4, 5: 0.6, 6: 0.7, 7: 0.7 }[nav];
    $("#view-pending").innerHTML = `<h2>${esc(name)}</h2><p>Sin ejecutar. Esta función llega en el hito ${ms}; hasta entonces no se muestran datos.</p>`;
  }
  if (v === "metrics") renderMetrics();
  if (v === "oracles") renderOracles();
  if (v === "run") { $("#run-target").textContent = state.target || "—"; $("#run-target").className = "mono"; }
}
$("#side").onclick = (e) => {
  const b = e.target.closest("button");
  if (!b) return;
  nav = +b.dataset.i;
  tab = nav === 2 ? 1 : nav === 3 ? 2 : nav === 4 ? 3 : 0;
  renderChrome(); fijarHash();
};
$("#tabs").onclick = (e) => {
  const b = e.target.closest("button");
  if (!b) return;
  tab = +b.dataset.i;
  if (tab === 0) nav = 1;
  if (tab === 4) nav = 2;
  renderChrome(); fijarHash();
};
$("#mtabs").onclick = (e) => {
  const b = e.target.closest("button");
  if (!b) return;
  mtab = +b.dataset.i;
  renderChrome(); renderMonitor();
};

function renderMonitor() {
  const el = $("#mbody"), r = state.lastRun;
  if (mtab === 1) {
    el.innerHTML = state.log.map((l) => `<div class="l">${esc(l)}</div>`).join("") || "Sin actividad.";
    el.scrollTop = el.scrollHeight;
  } else if (mtab === 0) {
    el.innerHTML = r ? (r.events.length ? r.events.map((e) => `<div class="l ${e.event}">${"  ".repeat(Math.min(e.depth, 12))}${e.event === "call" ? "→" : e.event === "return" ? "←" : "✗"} ${esc(e.func)} <span class="empty">${esc(e.file)}:${e.line}${e.type ? " · " + esc(e.type) : ""}</span></div>`).join("") + (r.events_truncated ? `<div class="l empty">… eventos truncados</div>` : "") : "Sin eventos registrados.") : `<div>Sin ejecutar — pulsa ▶ Ejecutar en «Traza dinámica». No hay eventos reales que mostrar.</div>`;
  } else if (mtab === 2) {
    el.innerHTML = r ? `<div class="l">estado: ${esc(r.status)} · ${r.duration_ms} ms · cpu ${r.resource.cpu_ms} ms · rss ${r.resource.max_rss_mb} MB</div><div class="l">resultado: ${esc(r.result ?? "—")}</div><div class="l">stdout: ${esc(r.stdout || "—")}</div>` : `<div>Sin resultados todavía.</div>`;
  } else {
    el.innerHTML = `<div>Sin ejecutar — los gráficos del monitor todavía no están implementados.</div>`;
  }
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
  const short = s.qualified_name.replace(`${s.module_id}.`, "");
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
    ${["function", "method", "class"].includes(s.kind) ? `<button id="gorun" class="link">▶ Ejecutar <code>m.${esc(short)}</code></button>` : ""}
    <p>${s.doc ? esc(s.doc) : '<span class="empty">Sin docstring.</span>'}</p>
    ${mod.parse_error ? `<p class="badge w">Error de parseo: ${esc(mod.parse_error)}</p>` : ""}
    <div id="src" class="empty">Cargando fuente…</div>`;
  const go = $("#gorun");
  if (go) go.onclick = () => openRun(`m.${short}`);
  try {
    const r = await api(`/api/source?target=${encodeURIComponent(state.target)}&symbol_id=${encodeURIComponent(id)}`);
    if (state.sel !== id) return;
    $("#src").className = "";
    $("#src").innerHTML = `<pre>${r.lines.map((l, i) => `${String(r.line_start + i).padStart(5)}  ${esc(l)}`).join("\n")}${r.truncated ? "\n… (truncado)" : ""}</pre>`;
  } catch (err) { $("#src").textContent = "No se pudo leer el fuente: " + err.message; }
}

function openRun(code) {
  nav = 3; tab = 2; renderChrome();
  if (code) $("#code").value = code;
  $("#code").focus();
}

function renderSamples() {
  $("#sample").innerHTML = state.samples.map((s, i) => `<option value="${i}">${esc(s.name)}</option>`).join("");
  $("#code").value = state.samples.length ? state.samples[0].code : "m";
}
$("#sample").onchange = (e) => { const s = state.samples[+e.target.value]; if (s) $("#code").value = s.code; };

function renderRun() {
  const r = state.lastRun, out = $("#runout");
  if (!r) return;
  out.className = "";
  const ok = r.ok;
  out.innerHTML = `
    <div><span class="badge ${ok ? "" : "w"}">${ok ? "ok" : esc(r.status)}</span> <span class="empty">${r.duration_ms} ms · cpu ${r.resource.cpu_ms} ms · rss ${r.resource.max_rss_mb} MB · ${r.events.length} eventos${r.events_truncated ? " (truncados)" : ""}</span></div>
    <dl><dt>Objetivo</dt><dd>${esc(r.target)}</dd><dt>Límites</dt><dd>${r.limits.timeout_s} s · ${r.limits.mem_mb} MB</dd></dl>
    <dl><dt>Resultado</dt><dd><pre class="out">${esc(r.result ?? "—")}</pre></dd>
    ${r.stdout ? `<dt>stdout</dt><dd><pre>${esc(r.stdout)}</pre></dd>` : ""}
    ${r.stderr ? `<dt>stderr</dt><dd><pre>${esc(r.stderr)}</pre></dd>` : ""}
    ${r.exception ? `<dt>Excepción</dt><dd><pre class="err">${esc(r.exception.type)}: ${esc(r.exception.message)}${r.exception.line ? `\nlínea ${r.exception.line}` : ""}</pre></dd>` : ""}</dl>
    <p class="hint">${esc(r.sandbox || "")}</p>`;
}

async function execute() {
  const code = $("#code").value;
  if (!state.target) return;
  $("#runbtn").disabled = true; $("#runmeta").textContent = "Ejecutando…";
  try {
    state.lastRun = await api("/api/run", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ target: state.target, code, timeout: 5 }) });
    renderRun(); renderStatus(); mtab = 0; renderChrome(); renderMonitor();
  } catch (e) { $("#runout").className = "empty"; $("#runout").textContent = "Error: " + e.message; }
  finally { $("#runbtn").disabled = false; $("#runmeta").textContent = ""; }
}
$("#runbtn").onclick = execute;

function renderStatus() {
  const d = state.data, r = state.lastRun;
  const phases = [["Exploración estructural", !!d, ""], ["Análisis estático", false, ""],
    ["Ejecución dinámica", !!(r && r.ok), r && !r.ok ? `con error (${r.status})` : ""],
    ["Correlación", false, ""], ["Verificación", false, ""]];
  const done = phases.filter((p) => p[1]).length;
  $("#status").innerHTML = `<div>${done} de ${phases.length} fases completadas</div><div class="bar"><b style="width:${(done / phases.length) * 100}%"></b></div>` +
    phases.map(([n, ok, note]) => `<div class="ph ${ok ? "done" : ""}"><i></i>${n}${ok ? "" : ` <span class="empty">· ${note || "sin ejecutar"}</span>`}</div>`).join("") +
    (r ? `<hr style="border-color:#12508a"><dl><dt>Última ejecución</dt><dd>${esc(r.status)} · ${r.duration_ms} ms</dd>
      <dt>Eventos</dt><dd>${r.events.length}${r.events_truncated ? " (truncados)" : ""}</dd>
      <dt>Aislamiento</dt><dd>subproceso + límites</dd></dl>` : "") +
    (d ? `<hr style="border-color:#12508a"><dl><dt>Módulos</dt><dd>${d.stats.modules}</dd><dt>Símbolos</dt><dd>${d.stats.symbols}</dd>
    <dt>Python</dt><dd>${esc(d.python.implementation)} ${esc(d.python.version)}</dd><dt>Exploración</dt><dd>${state.loadedMs} ms</dd></dl>
    <details><summary>Limitaciones</summary><ul>${d.limitations.map((l) => `<li>${esc(l)}</li>`).join("")}</ul></details>
    <a href="/api/explore?target=${encodeURIComponent(state.target)}" download="pyrax-${esc(state.target)}.json" style="color:var(--cyan)">Exportar JSON</a>` : "");
}

async function load(target) {
  state.target = target; state.sel = null; state.q = ""; $("#search").value = ""; state.open = new Set(); state.lastRun = null;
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
  try {
    state.samples = (await api(`/api/samples?target=${encodeURIComponent(target)}`)).samples;
    renderSamples();
  } catch (e) { state.samples = []; }
  renderStatus();
}

// --- rutas: cada vista tiene enlace propio y el hash manda ---------------------
const RUTAS = {
  estructura: [1, 0], explorador: [0, 0], metricas: [2, 1], dinamica: [3, 2],
  correlacion: [4, 3], oraculos: [2, 4], hallazgos: [5, 0], reportes: [6, 0],
  configuracion: [7, 0],
};
function rutaActual() {
  const par = Object.entries(RUTAS).find(([, [n, t]]) => n === nav && t === tab);
  return par ? par[0] : "estructura";
}
function aplicarHash() {
  const r = RUTAS[String(location.hash || "").replace("#", "")];
  if (r) { nav = r[0]; tab = r[1]; }
  return Boolean(r);
}
function fijarHash() {
  const r = "#" + rutaActual();
  if (location.hash !== r) history.replaceState(null, "", r);
}
window.addEventListener("hashchange", () => { aplicarHash(); renderChrome(); });

(async function init() {
  aplicarHash();
  renderChrome(); fijarHash(); renderMonitor(); renderStatus();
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

// --- verificación: controles, carga aparte y reintento -------------------------
function verControls(o) {
  const sel = $("#ver-target");
  if (sel.dataset.listo) return;
  sel.dataset.listo = "1";
  sel.innerHTML = `<option value="">todos los objetivos</option>` +
    o.targets.map((t) => `<option value="${esc(t.name)}">${esc(t.name)}</option>`).join("");
  sel.value = state.verTarget;
  sel.onchange = () => { state.verTarget = sel.value; renderVerify(true); };
  $("#ver-refresh").onclick = () => renderVerify(true);
}

async function renderVerify(force = false) {
  const tok = state.token;
  const clave = state.verTarget || "todos";
  if (!force && state.verify && state.verify.__clave === clave) { pintarVerify(state.verify); return; }
  $("#ch-verify").innerHTML = `<div class="empty">Ejecutando sondas…</div>`;
  $("#ver-meta").textContent = "ejecutando";
  try {
    const v = await api(`/api/verify${state.verTarget ? `?target=${encodeURIComponent(state.verTarget)}` : ""}`);
    if (tok !== state.token) return;   // el usuario cambió de vista: no pintes datos viejos
    v.__clave = clave;
    state.verify = v;
    $("#ver-meta").textContent = `${v.python} · ${v.resumen.sondas} sondas`;
    pintarVerify(v);
  } catch (e) {
    if (tok !== state.token) return;
    $("#ver-meta").textContent = "error";
    $("#ch-verify").innerHTML =
      `<div class="empty">No se pudo verificar: ${esc(e.message)} <button data-retry="1">Reintentar</button></div>`;
    const b = $("#ch-verify").querySelector("button[data-retry]");
    if (b) b.onclick = () => renderVerify(true);
  }
}

function pintarVerify(v) {
  const r = v.resumen;
  const col = (x) => x === "confirmado" ? "var(--green)" : x === "refutado" ? "var(--mut)" : "var(--amber)";
  $("#ch-verify").innerHTML =
    `<div class="legend" style="margin-bottom:8px">
       <span>Python <b>${esc(v.python)}</b></span>
       <span>sondas <b>${r.sondas}</b></span>
       <span><i style="background:var(--green)"></i>confirmadas <b>${r.confirmado}</b></span>
       <span><i style="background:var(--mut)"></i>refutadas <b>${r.refutado}</b></span>
       <span><i style="background:var(--amber)"></i>sin ejecutar <b>${r["sin ejecutar"]}</b></span>
     </div>
     <table class="tbl"><thead><tr><th>objetivo</th><th>sonda</th><th>candidatos</th><th>veredicto</th><th>señal</th></tr></thead><tbody>${
     v.resultados.map((x) => `<tr>
       <td>${esc(x.target)}</td>
       <td class="mono">${esc(x.sonda)}</td>
       <td>${x.candidatos}${x.superficie ? ' <span class="tagd">superficie</span>' : ""}</td>
       <td><span class="pill ${x.veredicto === "confirmado" ? "alto" : x.veredicto === "refutado" ? "bajo" : "medio"}">${esc(x.veredicto)}</span></td>
       <td>${esc(x.senal)}</td>
     </tr>`).join("")}</tbody></table>`;
}

// --- oráculos -----------------------------------------------------------------
async function renderOracles() {
  const tok = state.token;
  if (!state.oracles) {
    $("#or-kpis").innerHTML = `<div class="empty">Ejecutando oráculos…</div>`;
    $("#or-tbl").innerHTML = ""; $("#or-fail").innerHTML = "";
    try { state.oracles = await api("/api/oracles"); }
    catch (e) {
      if (tok === state.token) $("#or-kpis").innerHTML = `<div class="empty">Error: ${esc(e.message)}</div>`;
      return;
    }
  }
  if (tok !== state.token) return;
  const o = state.oracles, r = o.resumen;
  const kpi = (v, l, cls = "") => `<div class="kpi ${cls}"><b>${v}</b><span>${l}</span></div>`;
  $("#or-kpis").innerHTML = kpi(o.python, "intérprete") + kpi(o.resultados.length, "oráculos") +
    kpi(r.cumple, "cumplen", "ok") + kpi(r.falla, "fallan", r.falla ? "bad" : "") +
    kpi(r["no aplica"], "no aplican");
  $("#or-tbl").innerHTML = `<table class="tbl"><thead><tr><th>oráculo</th><th>módulo</th><th>familia</th><th>requisito</th><th>sev.</th><th>veredicto</th><th>observado</th></tr></thead><tbody>${
    o.resultados.map((x) => `<tr>
      <td class="mono">${esc(x.id)}</td>
      <td class="mono">${esc(x.modulo)}</td>
      <td>${esc(x.familia)}</td>
      <td>${esc(x.requisito)}</td>
      <td><span class="pill ${x.severidad}">${esc(x.severidad)}</span></td>
      <td><span class="pill ${x.veredicto === "cumple" ? "bajo" : x.veredicto === "falla" ? "critico" : "medio"}">${esc(x.veredicto)}</span></td>
      <td class="mono">${esc(x.observado)}</td>
    </tr>`).join("")}</tbody></table>`;
  const fallas = o.resultados.filter((x) => x.veredicto === "falla");
  $("#or-fail").innerHTML = fallas.length
    ? fallas.map((x) => `<div class="failbox"><b>${esc(x.id)}</b> <span class="pill ${x.severidad}">${esc(x.severidad)}</span>
        <p>${esc(x.requisito)}</p><p class="mono">observado: ${esc(x.observado)}</p>
        <p class="mono">esperado: ${esc(x.esperado)}</p><p class="empty">${esc(x.referencia)}</p></div>`).join("")
    : `<div class="empty">Ninguna: los ${o.resultados.length} oráculos coinciden con lo esperado en Python ${esc(o.python)}.</div>`;
}
