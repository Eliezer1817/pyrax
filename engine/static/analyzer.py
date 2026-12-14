"""Hito 0.2 · Análisis estático: grafo de llamadas y alcanzabilidad a sinks peligrosos.

Trabaja sobre el fuente que ya leyó el explorador (nunca importa el objetivo) y responde
una sola pregunta, con evidencia: ¿qué funciones públicas de este módulo pueden llegar a
una operación peligrosa, y por qué cadena de llamadas?

Lo que produce son candidatos verificables, no vulnerabilidades confirmadas: la
confirmación exige una entrada concreta que los dispare (hito 0.4/0.5).
"""
import ast
import sys
from pathlib import Path

from engine.discovery.explorer import PYRAX_VERSION, explore_stdlib, stdlib_root

SCHEMA_VERSION = "0.2"
MAX_DEPTH = 5

#: dotted name -> (categoría, severidad base, por qué importa)
SINKS = {
    "eval": ("ejecucion", "alta", "eval() ejecuta código arbitrario si el argumento no es de confianza"),
    "exec": ("ejecucion", "alta", "exec() ejecuta código arbitrario si el argumento no es de confianza"),
    "compile": ("ejecucion", "media", "compile() prepara código para ejecutarse; el riesgo aparece al ejecutarlo"),
    "__import__": ("ejecucion", "media", "import dinámico: el nombre del módulo puede venir de afuera"),
    "os.system": ("shell", "alta", "pasa la cadena a /bin/sh; sin escapado es inyección de comandos"),
    "os.popen": ("shell", "alta", "pasa la cadena a /bin/sh; sin escapado es inyección de comandos"),
    "os.exec": ("shell", "alta", "os.exec* reemplaza el proceso; con argumentos externos permite ejecución arbitraria"),
    "os.spawn": ("shell", "alta", "os.spawn* lanza un programa con argumentos externos"),
    "subprocess.run": ("shell", "media", "riesgo alto solo con shell=True o con argv armado a mano"),
    "subprocess.call": ("shell", "media", "riesgo alto solo con shell=True o con argv armado a mano"),
    "subprocess.check_output": ("shell", "media", "riesgo alto solo con shell=True o con argv armado a mano"),
    "subprocess.check_call": ("shell", "media", "riesgo alto solo con shell=True o con argv armado a mano"),
    "subprocess.Popen": ("shell", "media", "riesgo alto solo con shell=True o con argv armado a mano"),
    "pickle.loads": ("deserializacion", "alta", "deserializar datos no confiables ejecuta código arbitrario"),
    "pickle.load": ("deserializacion", "alta", "deserializar datos no confiables ejecuta código arbitrario"),
    "marshal.loads": ("deserializacion", "alta", "marshal no valida: no apto para datos no confiables"),
    "tarfile.extractall": ("rutas", "alta", "CVE-2007-4559: sin filter='data' un ../ escapa del destino"),
    "tarfile.extract": ("rutas", "alta", "CVE-2007-4559: sin filter='data' un ../ escapa del destino"),
    "zipfile.extractall": ("rutas", "baja", "zipfile descarta los componentes '..' y la unidad (verificado): el traversal relativo no prospera; el riesgo es sobrescribir archivos dentro del destino"),
    "zipfile.extract": ("rutas", "baja", "zipfile descarta los componentes '..' y la unidad (verificado): el traversal relativo no prospera"),
    "shutil.unpack_archive": ("rutas", "baja", "delega en tarfile/zipfile: tarfile valida rutas desde 3.14 y zipfile descarta '..'"),
    "tempfile.mktemp": ("carrera", "media", "TOCTOU: entre el nombre y el uso otro proceso puede crear el archivo"),
    "random.random": ("cripto", "media", "Mersenne Twister no es criptográficamente seguro"),
    "random.randint": ("cripto", "media", "Mersenne Twister no es criptográficamente seguro"),
    "random.choice": ("cripto", "media", "Mersenne Twister no es criptográficamente seguro"),
    "hashlib.md5": ("cripto", "media", "MD5 está roto para firmas y colisiones"),
    "hashlib.sha1": ("cripto", "media", "SHA-1 está roto para firmas y colisiones"),
    "os.remove": ("destructivo", "media", "borra un archivo: con una ruta de afuera destruye datos ajenos al módulo"),
    "os.unlink": ("destructivo", "media", "borra un archivo: con una ruta de afuera destruye datos ajenos al módulo"),
    "os.rmdir": ("destructivo", "media", "borra un directorio con una ruta que puede venir de afuera"),
    "os.truncate": ("destructivo", "media", "trunca un archivo a la longitud indicada, sin preguntar"),
    "shutil.rmtree": ("destructivo", "alta", "borra un árbol completo: un .. o un enlace simbólico destruye fuera del destino"),
    "os.chmod": ("permisos", "baja", "permisos amplios sobre archivos compartidos"),
    "os.chown": ("permisos", "baja", "cambio de dueño sobre archivos compartidos"),
}

PREFIX_SINKS = {
    "os.exec": "os.exec",
    "os.spawn": "os.spawn",
}

#: métodos cuyo nombre solo ya delata el riesgo, aunque no se sepa la clase del objeto
ATTR_SINKS = {
    "extractall": "tarfile.extractall",
}

TAR_SINKS = {"tarfile.extractall", "tarfile.extract", "shutil.unpack_archive"}

SHELL_KW_SINKS = {"subprocess.run", "subprocess.call", "subprocess.check_output",
                  "subprocess.check_call", "subprocess.Popen"}

SEVERITY_ORDER = {"alta": 3, "media": 2, "baja": 1}

LIMITATIONS = [
    "La resolución de llamadas es por nombre, no por tipo: una llamada a un método homónimo "
    "puede atribuirse a la clase equivocada (falsos positivos y negativos).",
    "El flujo de datos es una aproximación por nombre de parámetro: no sigue atributos, "
    "globales, contenedores ni funciones que devuelven datos. Un sink marcado como contaminado "
    "puede no ser explotable, y uno sin marcar puede serlo.",
    "Alcanzar un sink no prueba que la entrada del atacante llegue hasta él: cada candidato "
    "necesita una entrada concreta que lo dispare (hitos 0.4 y 0.5).",
    "Solo se ven funciones y métodos de nivel de módulo/clase; los anidados y los creados por "
    "reflexión no se resuelven.",
    "Solo cubre código Python: las extensiones nativas (_io, _pickle, _socket, el núcleo en C) "
    "no tienen fuente .py y quedan fuera del análisis.",
]


def _dotted(node, aliases):
    """Nombre punteado de la función llamada, resolviendo alias de import."""
    parts = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if not isinstance(cur, ast.Name):
        return None
    parts.append(cur.id)
    parts.reverse()
    if parts[0] in aliases:
        parts[0] = aliases[parts[0]]
    return ".".join(parts)


def _collect_calls(node, out):
    """Llamadas dentro de un cuerpo, sin entrar en defs anidadas ni clases."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        if isinstance(child, ast.Call):
            out.append(child)
        _collect_calls(child, out)


def _param_names(node):
    """Nombres de todos los parámetros de una función."""
    a = node.args
    names = [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs]
    if a.vararg:
        names.append(a.vararg.arg)
    if a.kwarg:
        names.append(a.kwarg.arg)
    return set(names)


def _derives_from(node, names):
    """¿El subárbol usa alguno de estos nombres? Aproximación de flujo de datos."""
    if not names:
        return False
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and child.id in names:
            return True
    return False


def _score(severity, tainted, depth):
    """Prioridad: severidad, si el dato viene del llamador, y qué tan cerca está el sink."""
    base = SEVERITY_ORDER[severity] * (2 if tainted else 1)
    return round(base / (1 + 0.5 * depth), 2)


def _aliases(tree):
    """Mapa de nombres locales -> dotted name real, a partir de los import."""
    out = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    out[a.asname] = a.name
                else:
                    out[a.name.split(".")[0]] = a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            for a in node.names:
                if a.name == "*":
                    continue
                out[a.asname or a.name] = f"{base}.{a.name}" if base else a.name
    return out


def _tar_severity(call):
    """Severidad de una extracción según el filtro explícito y el intérprete que corre PYRAX."""
    if any(k.arg == "filter" for k in call.keywords):
        return "baja", "filtro explícito: la validación de rutas depende de ese filtro"
    if sys.version_info >= (3, 14):
        return "media", ("sin filter=: este intérprete (3.14+) aplica data_filter por defecto, "
                         "así que un ../ se rechaza; el riesgo depende del llamador")
    return "alta", (f"sin filter=: en este intérprete ({sys.version_info.major}.{sys.version_info.minor}) "
                    "el filtro por defecto es fully_trusted, así que un ../ escapa del destino "
                    "(mecanismo de CVE-2007-4559)")


def _sink_of(dotted, call):
    """(sink, categoría, severidad, nota) si la llamada es un sink, si no None."""
    if not dotted:
        return None
    key, uncertain = dotted, False
    if key not in SINKS:
        for prefix, canonical in PREFIX_SINKS.items():
            if dotted.startswith(prefix):
                key = canonical
                break
    if key not in SINKS and dotted.rsplit(".", 1)[-1] in ATTR_SINKS:
        key, uncertain = ATTR_SINKS[dotted.rsplit(".", 1)[-1]], True
    if key not in SINKS:
        return None
    category, severity, note = SINKS[key]
    if key in TAR_SINKS and not uncertain:
        severity, note = _tar_severity(call)
    elif uncertain:
        severity = "baja" if any(k.arg == "filter" for k in call.keywords) else "media"
        note = ("atribuido por nombre de método: si el objeto es tarfile y no se pasa filter=, "
                "un ../ escapa en <3.14 (verificado con experiments/verify_extraction.py); "
                "si es zipfile, descarta los componentes '..'")
    if dotted in SHELL_KW_SINKS:
        shell = next((k.value for k in call.keywords if k.arg == "shell"), None)
        if isinstance(shell, ast.Constant) and shell.value is True:
            severity = "alta"
            note = "shell=True con argumentos externos es inyección de comandos"
        else:
            severity = "baja"
            note = "sin shell=True el riesgo baja: requiere argv armado con entrada externa"
    return dotted, category, severity, note


class _ModuleFacts:
    """Funciones, llamadas y sinks de un módulo."""

    def __init__(self, module_id, rel, source):
        self.module_id, self.rel = module_id, rel
        self.tree = ast.parse(source, filename=rel)
        self.aliases = _aliases(self.tree)
        self.funcs = {}     # qname -> {"cls": str|None, "line": int, "public": bool}
        self.calls = []     # {"caller", "callee", "line", "external"}
        self.sinks = []     # {"function", "sink", "line", "category", "severity", "note"}
        self.classes = set()
        self._collect(self.tree.body, None, module_id)

    def _collect(self, body, cls, prefix):
        for node in body:
            if isinstance(node, ast.ClassDef):
                qname = f"{prefix}.{node.name}"
                self.classes.add(node.name)
                self._collect(node.body, node.name, qname)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qname = f"{prefix}.{node.name}"
                params = _param_names(node)
                self.funcs[qname] = {"cls": cls, "line": node.lineno, "params": params,
                                     "public": not node.name.startswith("_") and (cls is None or not cls.startswith("_"))}
                calls = []
                _collect_calls(node, calls)
                for call in calls:
                    dotted = _dotted(call.func, self.aliases)
                    if not dotted:
                        continue
                    arg_tainted = (any(_derives_from(a, params) for a in call.args)
                                   or any(_derives_from(k.value, params) for k in call.keywords))
                    sink = _sink_of(dotted, call)
                    if sink:
                        self.sinks.append({"function": qname, "sink": sink[0], "line": call.lineno,
                                           "category": sink[1], "severity": sink[2], "note": sink[3],
                                           "tainted": arg_tainted})
                    self.calls.append({"caller": qname, "callee": dotted, "line": call.lineno,
                                       "external": sink is not None, "arg_tainted": arg_tainted})
            elif isinstance(node, (ast.If, ast.Try, ast.With, ast.For, ast.While, ast.AsyncFor,
                                   ast.AsyncWith, ast.Match)):
                blocks = [getattr(node, "body", [])]
                blocks += [getattr(node, "orelse", []) or []]
                if isinstance(node, ast.Try):
                    blocks += [h.body for h in node.handlers] + [node.finalbody]
                if isinstance(node, ast.Match):
                    blocks = [c.body for c in node.cases]
                for b in blocks:
                    self._collect(b, cls, prefix)

    def resolve(self, caller, callee):
        """qname local del destino, o None si es externo al módulo."""
        if callee in self.funcs:
            return callee
        cls = self.funcs.get(caller, {}).get("cls")
        if callee.startswith("self.") and cls:
            cand = f"{self.module_id}.{cls}.{callee.split('.', 1)[1]}"
            if cand in self.funcs:
                return cand
        if cls and f"{self.module_id}.{cls}.{callee}" in self.funcs:
            return f"{self.module_id}.{cls}.{callee}"
        short = callee.rsplit(".", 1)[-1]
        hits = [q for q in self.funcs if q.rsplit(".", 1)[-1] == short]
        if len(hits) == 1:
            return hits[0]
        if callee in self.classes:
            return None
        return None


def analyze(name: str):
    """Analiza un objetivo de la biblioteca estándar y devuelve candidatos con evidencia."""
    return analyze_result(explore_stdlib(name), stdlib_root())


def analyze_result(result: dict, root: Path):
    """Igual que analyze(), pero sobre un resultado del explorador y su raíz."""
    name = result["target"]["name"]
    facts, parse_errors = [], []
    for mod in result["modules"]:
        if mod["parse_error"]:
            parse_errors.append({"module": mod["module_id"], "error": mod["parse_error"]})
            continue
        path = root / mod["file"]
        try:
            facts.append(_ModuleFacts(mod["module_id"], mod["file"], path.read_bytes()))
        except (SyntaxError, ValueError, OSError) as e:
            parse_errors.append({"module": mod["module_id"], "error": f"{type(e).__name__}: {e}"})

    # grafo: qname -> [(callee_qname, línea)]
    graph, sinks_by_func, sources = {}, {}, {}
    for f in facts:
        sources.update({q: f for q in f.funcs})
        for c in f.calls:
            target = f.resolve(c["caller"], c["callee"])
            if target:
                graph.setdefault(c["caller"], []).append((target, c["line"], c["arg_tainted"]))
        for s in f.sinks:
            sinks_by_func.setdefault(s["function"], []).append(s)

    findings = []
    for entry, f in sources.items():
        if not f.funcs[entry]["public"]:
            continue
        # BFS con camino y contaminación: los parámetros de una entrada pública son
        # datos del llamador, y el dato sobrevive mientras cada salto lo propague.
        queue = [(entry, [entry], True)]
        seen = {(entry, True)}
        while queue:
            current, path, tainted = queue.pop(0)
            if len(path) > MAX_DEPTH:
                continue
            for sink in sinks_by_func.get(current, []):
                t = bool(tainted and sink["tainted"])
                findings.append({
                    "entry": entry, "entry_line": f.funcs[entry]["line"],
                    "sink": sink["sink"], "sink_line": sink["line"],
                    "category": sink["category"], "severity": sink["severity"],
                    "note": sink["note"], "depth": len(path) - 1, "path": list(path),
                    "file": sources[current].rel, "tainted": t,
                    "score": _score(sink["severity"], t, len(path) - 1),
                })
            for target, _line, edge_tainted in graph.get(current, []):
                state = (target, bool(tainted and edge_tainted))
                if state not in seen:
                    seen.add(state)
                    queue.append((target, path + [target], state[1]))

    findings.sort(key=lambda x: (-x["score"], -SEVERITY_ORDER[x["severity"]], x["depth"], x["entry"], x["sink"]))
    by_sev = {}
    for x in findings:
        by_sev[x["severity"]] = by_sev.get(x["severity"], 0) + 1
    by_cat = {}
    for x in findings:
        by_cat[x["category"]] = by_cat.get(x["category"], 0) + 1
    tainted = sum(1 for x in findings if x["tainted"])

    return {
        "schema_version": SCHEMA_VERSION,
        "pyrax_version": PYRAX_VERSION,
        "target": name,
        "stats": {"functions": len(sources), "edges": sum(len(v) for v in graph.values()),
                  "sinks": sum(len(v) for v in sinks_by_func.values()), "findings": len(findings),
                  "by_severity": dict(sorted(by_sev.items())), "by_category": dict(sorted(by_cat.items())),
                  "tainted": tainted, "top_score": findings[0]["score"] if findings else 0},
        "findings": findings,
        "sinks": [dict(s, file=f.rel) for f in facts for s in f.sinks],
        "call_graph": [{"caller": c["caller"], "callee": t, "line": line}
                       for f in facts for c in f.calls for t, line in [(f.resolve(c["caller"], c["callee"]), c["line"])] if t],
        "parse_errors": parse_errors,
        "limitations": list(LIMITATIONS),
    }


def render_report(results, title="PYRAX · informe estático"):
    """Informe Markdown legible a partir de uno o más resultados de analyze()."""
    out = [f"# {title}", "",
           "Candidatos detectados por alcanzabilidad estática, ordenados por prioridad. "
           "**No son vulnerabilidades confirmadas**: falta la entrada concreta que dispare cada cadena.",
           "", "`dato` = el argumento del sink se deriva de un parámetro de la entrada pública, "
           "así que el llamador lo controla. Sin esa marca, el sink se llama con datos internos.", ""]
    total = {}
    for r in results:
        for k, v in r["stats"]["by_severity"].items():
            total[k] = total.get(k, 0) + v
    out += ["| objetivo | funciones | aristas | sinks | candidatos | con dato del llamador |",
            "|---|---|---|---|---|---|"]
    for r in results:
        s = r["stats"]
        out.append(f"| `{r['target']}` | {s['functions']} | {s['edges']} | {s['sinks']} | "
                   f"{s['findings']} | {s['tainted']} |")
    out += ["", f"Totales por severidad: " + ", ".join(f"{k} {v}" for k, v in sorted(total.items())) or "sin candidatos", ""]
    for r in results:
        out += [f"## `{r['target']}`", ""]
        if not r["findings"]:
            out += ["Sin candidatos: ninguna función pública alcanza un sink del catálogo.", ""]
            continue
        for f in r["findings"][:40]:
            chain = " → ".join(p.rsplit(".", 1)[-1] for p in f["path"])
            marca = " · **dato del llamador**" if f["tainted"] else ""
            out.append(f"- **[{f['severity']}] {f['category']}** · prioridad {f['score']} · "
                       f"`{f['entry']}` ({f['file']}:{f['entry_line']}) → `{f['sink']}` "
                       f"({f['file']}:{f['sink_line']}) · profundidad {f['depth']}{marca}")
            out.append(f"  - cadena: `{chain}`")
            out.append(f"  - {f['note']}")
        if len(r["findings"]) > 40:
            out.append(f"- … y {len(r['findings']) - 40} candidatos más en el JSON")
        out.append("")
    return "\n".join(out)
