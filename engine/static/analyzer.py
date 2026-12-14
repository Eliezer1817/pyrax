"""Hito 0.2 · Análisis estático: grafo de llamadas y alcanzabilidad a sinks peligrosos.

Trabaja sobre el fuente que ya leyó el explorador (nunca importa el objetivo) y responde
una sola pregunta, con evidencia: ¿qué funciones públicas de este módulo pueden llegar a
una operación peligrosa, y por qué cadena de llamadas?

Lo que produce son candidatos verificables, no vulnerabilidades confirmadas: la
confirmación exige una entrada concreta que los dispare (hito 0.4/0.5).
"""
import ast
import sys
from functools import lru_cache
from pathlib import Path

from engine.discovery.explorer import PYRAX_VERSION, explore_stdlib, stdlib_root

SCHEMA_VERSION = "0.2"
MAX_DEPTH = 5

#: dotted name -> (categoría, severidad base, por qué importa)
SINKS = {
    # --- ejecución de código: control total del proceso ---
    "eval": ("ejecucion", "critico", "eval() ejecuta código arbitrario si el argumento no es de confianza"),
    "exec": ("ejecucion", "critico", "exec() ejecuta código arbitrario si el argumento no es de confianza"),
    "compile": ("ejecucion", "alto", "compile() prepara código para ejecutarse; el riesgo aparece al ejecutarlo"),
    "__import__": ("ejecucion", "medio", "import dinámico: el nombre del módulo puede venir de afuera"),
    "os.system": ("shell", "critico", "pasa la cadena a /bin/sh; sin escapado es inyección de comandos"),
    "os.popen": ("shell", "critico", "pasa la cadena a /bin/sh con shell=True; verificado que ejecuta el segundo comando"),
    "os.exec": ("shell", "critico", "os.exec* reemplaza el proceso; con argumentos externos permite ejecución arbitraria"),
    "os.spawn": ("shell", "critico", "os.spawn* lanza un programa con argumentos externos"),
    "subprocess.run": ("shell", "alto", "riesgo alto solo con shell=True o con argv armado a mano"),
    "subprocess.call": ("shell", "alto", "riesgo alto solo con shell=True o con argv armado a mano"),
    "subprocess.check_output": ("shell", "alto", "riesgo alto solo con shell=True o con argv armado a mano"),
    "subprocess.check_call": ("shell", "alto", "riesgo alto solo con shell=True o con argv armado a mano"),
    "subprocess.Popen": ("shell", "alto", "riesgo alto solo con shell=True o con argv armado a mano"),
    # --- deserialización: ejecución de código al leer datos ---
    "pickle.loads": ("deserializacion", "critico", "deserializar datos no confiables ejecuta código arbitrario"),
    "pickle.load": ("deserializacion", "critico", "deserializar datos no confiables ejecuta código arbitrario"),
    "marshal.loads": ("deserializacion", "critico", "marshal no valida: no apto para datos no confiables"),
    # --- escritura fuera del destino ---
    "tarfile.extractall": ("rutas", "alto", "CVE-2007-4559: sin filter='data' un ../ escapa del destino"),
    "tarfile.extract": ("rutas", "alto", "CVE-2007-4559: sin filter='data' un ../ escapa del destino"),
    "zipfile.extractall": ("rutas", "bajo", "zipfile descarta los componentes '..' y la unidad (verificado): el traversal relativo no prospera"),
    "zipfile.extract": ("rutas", "bajo", "zipfile descarta los componentes '..' y la unidad (verificado): el traversal relativo no prospera"),
    "shutil.unpack_archive": ("rutas", "bajo", "delega en tarfile/zipfile: tarfile valida rutas desde 3.14 y zipfile descarta '..'"),
    # --- destrucción de datos ---
    "os.remove": ("destructivo", "medio", "borra un archivo: con una ruta de afuera destruye datos ajenos al módulo"),
    "os.unlink": ("destructivo", "medio", "borra un archivo: con una ruta de afuera destruye datos ajenos al módulo"),
    "os.rmdir": ("destructivo", "medio", "borra un directorio con una ruta que puede venir de afuera"),
    "os.truncate": ("destructivo", "medio", "trunca un archivo a la longitud indicada, sin preguntar"),
    "shutil.rmtree": ("destructivo", "alto", "borra un árbol completo: un .. o un enlace simbólico destruye fuera del destino"),
    # --- permisos y cripto ---
    "os.chmod": ("permisos", "bajo", "permisos amplios sobre archivos compartidos"),
    "os.chown": ("permisos", "bajo", "cambio de dueño sobre archivos compartidos"),
    "tempfile.mktemp": ("carrera", "medio", "TOCTOU: entre el nombre y el uso otro proceso puede crear el archivo"),
    "random.random": ("cripto", "medio", "Mersenne Twister no es criptográficamente seguro"),
    "random.randint": ("cripto", "medio", "Mersenne Twister no es criptográficamente seguro"),
    "random.choice": ("cripto", "medio", "Mersenne Twister no es criptográficamente seguro"),
    "hashlib.md5": ("cripto", "medio", "MD5 está roto para firmas y colisiones"),
    "hashlib.sha1": ("cripto", "medio", "SHA-1 está roto para firmas y colisiones"),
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

# Sinks que ya son peligrosos como API pública: el módulo no los llama, los llama quien
# usa el módulo. Sin esto, pickle.loads no aparece nunca como candidato.
API_SINKS = {"pickle.loads", "pickle.load", "marshal.loads", "os.system", "os.popen", "os.exec",
             "subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output",
             "subprocess.check_call", "shutil.unpack_archive", "tarfile.extractall",
             "zipfile.extractall"}

# Sinks que como API pública dependen de cómo los llame el llamador (shell=True, filter=,
# destino): el nivel baja a medio y la nota dice cuál es la condición.
API_CONDICIONALES = {"subprocess.run", "subprocess.Popen", "subprocess.call",
                     "subprocess.check_output", "subprocess.check_call",
                     "shutil.unpack_archive", "tarfile.extractall", "zipfile.extractall"}

SHELL_KW_SINKS = {"subprocess.run", "subprocess.call", "subprocess.check_output",
                  "subprocess.check_call", "subprocess.Popen"}

#: escala de cuatro niveles, de menor a mayor
LEVELS = ["bajo", "medio", "alto", "critico"]
# Regla: crítico se reserva para un fallo confirmado del intérprete. Una API peligrosa
# alcanzable con datos del llamador es la superficie donde un fallo se vuelve grave, no un
# fallo: eso es alto. El análisis estático no puede confirmar un fallo, así que su techo es alto.
TECHO_ESTATICO = "alto"

#: cuántos módulos de la stdlib importan al objetivo -> qué tan lejos llega un fallo suyo
REACH_LEVELS = [(30, "extendido"), (5, "común"), (0, "nicho")]
REACH_WEIGHT = {"nicho": 1.0, "común": 1.25, "extendido": 1.5}

LIMITATIONS = [
    "La resolución de llamadas es por nombre, no por tipo: una llamada a un método homónimo "
    "puede atribuirse a la clase equivocada (falsos positivos y negativos).",
    "El flujo de datos sigue parámetros y, como señal aparte, atributos de self (campo "
    "'via_atributo', que no altera el nivel). No sigue globales, contenedores, funciones que "
    "devuelven datos ni estado entre objetos: un sink marcado puede no ser explotable, y uno "
    "sin marcar puede serlo.",
    "Alcanzar un sink no prueba que la entrada del atacante llegue hasta él: cada candidato "
    "necesita una entrada concreta que lo dispare (hitos 0.4 y 0.5).",
    "Solo se ven funciones y métodos de nivel de módulo/clase; los anidados y los creados por "
    "reflexión no se resuelven.",
    "Solo cubre código Python: las extensiones nativas (_io, _pickle, _socket, el núcleo en C) "
    "no tienen fuente .py y quedan fuera del análisis.",
    "Crítico se reserva para un fallo confirmado del intérprete: una API peligrosa con datos "
    "del llamador es alto, porque es la superficie donde un fallo se vuelve grave, no el fallo.",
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


@lru_cache(maxsize=32)
def _importers(target, root_str):
    """Cuántos módulos de la biblioteca estándar importan al objetivo."""
    root = Path(root_str)
    count = 0
    patrones = (f"import {target}", f"from {target}")
    for path in root.rglob("*.py"):
        if {"site-packages", "dist-packages"} & set(path.parts):
            continue
        try:
            src = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if any(p in src for p in patrones):
            count += 1
    return count


def _reach(target, root):
    """(número de importadores, etiqueta de alcance)."""
    n = _importers(target, str(root))
    for umbral, etiqueta in REACH_LEVELS:
        if n >= umbral:
            return n, etiqueta
    return n, "nicho"


def _escalate(level, steps):
    i = LEVELS.index(level) + steps
    return LEVELS[max(0, min(len(LEVELS) - 1, i))]


def _classify(base, tainted, reach_label):
    """Los cuatro niveles, con el motivo escrito."""
    steps, razones = 0, []
    if tainted:
        steps += 1
        razones.append("+1 el argumento viene del llamador")
    else:
        razones.append("sin dato del llamador")
    if reach_label == "extendido":
        steps += 1
        razones.append("+1 alcance extendido")
    if base == "critico" and not tainted:
        steps -= 1
        razones.append("-1 sink crítico alimentado con datos internos")
    nivel = _escalate(base, steps)
    if LEVELS.index(nivel) > LEVELS.index(TECHO_ESTATICO):
        nivel = TECHO_ESTATICO
        razones.append("techo estático: crítico se reserva para un fallo confirmado del intérprete")
    return nivel, "; ".join(razones)


def _param_names(node):
    """Nombres de todos los parámetros de una función."""
    a = node.args
    names = [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs]
    if a.vararg:
        names.append(a.vararg.arg)
    if a.kwarg:
        names.append(a.kwarg.arg)
    return set(names)


def _has_self_attr(node):
    """¿El subárbol lee un atributo de self (self.path, self.headers...)? """
    return any(isinstance(c, ast.Attribute) and isinstance(c.value, ast.Name) and c.value.id == "self"
               for c in ast.walk(node))


def _self_derived(node):
    """Variables locales que se calculan a partir de self.<algo>, con punto fijo corto."""
    asignaciones = []
    for child in ast.walk(node):
        if isinstance(child, ast.Assign):
            for target in child.targets:
                if isinstance(target, ast.Name):
                    asignaciones.append((target.id, child.value))
        elif isinstance(child, ast.AnnAssign) and isinstance(child.target, ast.Name) and child.value:
            asignaciones.append((child.target.id, child.value))
        elif isinstance(child, ast.For) and isinstance(child.target, ast.Name):
            asignaciones.append((child.target.id, child.iter))
    derivadas = set()
    for _ in range(4):
        for nombre, valor in asignaciones:
            if nombre in derivadas:
                continue
            if _has_self_attr(valor) or any(
                    isinstance(n, ast.Name) and n.id in derivadas for n in ast.walk(valor)):
                derivadas.add(nombre)
    return derivadas


def _derives_from(node, names):
    """¿El subárbol usa alguno de estos nombres? Aproximación de flujo de datos."""
    if not names:
        return False
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and child.id in names:
            return True
    return False


def _score(severity, tainted, depth, reach_label="nicho"):
    """Prioridad: nivel, dato del llamador, alcance del módulo y distancia al sink."""
    base = LEVELS.index(severity) + 1
    return round(base * (2 if tainted else 1) * REACH_WEIGHT[reach_label] / (1 + 0.5 * depth), 2)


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
        return "bajo", "filtro explícito: la validación de rutas depende de ese filtro"
    if sys.version_info >= (3, 14):
        return "medio", ("sin filter=: este intérprete (3.14+) aplica data_filter por defecto, "
                         "así que un ../ se rechaza; el riesgo depende del llamador")
    return "alto", (f"sin filter=: en este intérprete ({sys.version_info.major}.{sys.version_info.minor}) "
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
        severity = "bajo" if any(k.arg == "filter" for k in call.keywords) else "medio"
        note = ("atribuido por nombre de método: si el objeto es tarfile y no se pasa filter=, "
                "un ../ escapa en <3.14 (verificado con experiments/verify_extraction.py); "
                "si es zipfile, descarta los componentes '..'")
    if dotted in SHELL_KW_SINKS:
        shell = next((k.value for k in call.keywords if k.arg == "shell"), None)
        if isinstance(shell, ast.Constant) and shell.value is True:
            severity = "critico"
            note = "shell=True con argumentos externos es inyección de comandos"
        else:
            severity = "bajo"
            note = "sin shell=True el riesgo baja: requiere argv armado con entrada externa"
    return dotted, category, severity, note


class _ModuleFacts:
    """Funciones, llamadas y sinks de un módulo."""

    def __init__(self, module_id, rel, source):
        self.module_id, self.rel = module_id, rel
        self.tree = ast.parse(source, filename=rel)
        self.aliases = _aliases(self.tree)
        # nombres que en este intérprete se resuelven a una extensión en C (_pickle.loads)
        self.en_c = {local: dotted for local, dotted in self.aliases.items()
                     if dotted.split(".")[0].startswith("_")}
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
                desde_self = _self_derived(node)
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
                    arg_attr = any(_has_self_attr(a) or _derives_from(a, desde_self)
                                   for a in call.args) or any(
                        _has_self_attr(k.value) or _derives_from(k.value, desde_self)
                        for k in call.keywords)
                    sink = _sink_of(dotted, call)
                    if sink:
                        self.sinks.append({"function": qname, "sink": sink[0], "line": call.lineno,
                                           "category": sink[1], "severity": sink[2], "note": sink[3],
                                           "tainted": arg_tainted, "via_atributo": arg_attr})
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


_ANALYSIS_CACHE = {}


def analyze(name: str):
    """Analiza un objetivo de la biblioteca estándar y devuelve candidatos con evidencia."""
    if name not in _ANALYSIS_CACHE:
        _ANALYSIS_CACHE[name] = analyze_result(explore_stdlib(name), stdlib_root())
    return _ANALYSIS_CACHE[name]


def analyze_result(result: dict, root: Path):
    """Igual que analyze(), pero sobre un resultado del explorador y su raíz."""
    name = result["target"]["name"]
    n_importers, reach_label = _reach(name, root)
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
                nivel, motivo = _classify(sink["severity"], t, reach_label)
                findings.append({
                    "entry": entry, "entry_line": f.funcs[entry]["line"],
                    "sink": sink["sink"], "sink_line": sink["line"],
                    "category": sink["category"], "severity": nivel,
                    "base_severity": sink["severity"], "rubric": motivo,
                    "note": sink["note"], "depth": len(path) - 1, "path": list(path),
                    "file": sources[current].rel, "tainted": t,
                    "via_atributo": bool(sink.get("via_atributo")),
                    "score": _score(nivel, t, len(path) - 1, reach_label),
                })
            for target, _line, edge_tainted in graph.get(current, []):
                state = (target, bool(tainted and edge_tainted))
                if state not in seen:
                    seen.add(state)
                    queue.append((target, path + [target], state[1]))

    # La API pública como sink: pickle.loads no llama a nada peligroso, es peligroso cuando
    # el llamador le pasa datos de afuera. Sin esto, el RCE canónico no aparece.
    for entry, f in sources.items():
        if not f.funcs[entry]["public"] or not f.funcs[entry]["params"]:
            continue
        clave = entry if entry in API_SINKS else next(
            (canon for prefijo, canon in PREFIX_SINKS.items()
             if entry.startswith(prefijo) and canon in API_SINKS), None)
        if clave is None:
            continue
        category, severity, note = SINKS[clave]
        if clave in API_CONDICIONALES:
            severity = "medio"
            note = (f"{note}. Como API pública el nivel baja: la condición la pone el llamador "
                    "(shell=True, filter= o destino a elección)")
        nivel, motivo = _classify(severity, True, reach_label)
        findings.append({
            "entry": entry, "entry_line": f.funcs[entry]["line"],
            "sink": clave, "sink_line": f.funcs[entry]["line"],
            "category": category, "severity": nivel, "base_severity": severity,
            "rubric": f"{motivo}; la API pública es el sink",
            "note": note, "depth": 0, "path": [entry], "file": f.rel,
            "tainted": True, "via_atributo": False, "api": True,
            "score": _score(nivel, True, 0, reach_label),
        })

    # API pública resuelta a una extensión en C: el nombre público es un sink pero su
    # implementación no tiene fuente .py. Se reporta el camino en Python puro y se avisa.
    sombreados = []
    for f in facts:
        for local, dotted in f.en_c.items():
            publico = f"{f.module_id}.{local}"
            clave = publico if publico in API_SINKS else next(
                (canon for prefijo, canon in PREFIX_SINKS.items()
                 if publico.startswith(prefijo) and canon in API_SINKS), None)
            if clave is None:
                continue
            sombreados.append(publico)
            interno = f"{f.module_id}._{local}"
            if interno not in sources:
                continue
            category, severity, note = SINKS[clave]
            nivel, motivo = _classify(severity, True, reach_label)
            findings.append({
                "entry": interno, "entry_line": sources[interno].funcs[interno]["line"],
                "sink": clave, "sink_line": sources[interno].funcs[interno]["line"],
                "category": category, "severity": nivel, "base_severity": severity,
                "rubric": f"{motivo}; el nombre público es un alias",
                "note": (f"{note}. En este intérprete `{local}` se resuelve a `{dotted}` "
                         f"(extensión en C, sin fuente .py); `{interno}` es el camino en Python puro"),
                "depth": 0, "path": [interno], "file": sources[interno].rel,
                "tainted": True, "via_atributo": False, "api": True, "alias_c": True,
                "score": _score(nivel, True, 0, reach_label),
            })

    # Una función que llama al mismo sink en la misma línea es un candidato, no tres filas.
    vistos, unicos = set(), []
    for x in findings:
        clave = (x["entry"], x["sink"], x["entry_line"])
        if clave in vistos:
            continue
        vistos.add(clave)
        unicos.append(x)
    findings = unicos

    findings.sort(key=lambda x: (-x["score"], -LEVELS.index(x["severity"]), x["depth"], x["entry"], x["sink"]))
    by_sev = {nivel: 0 for nivel in reversed(LEVELS)}
    for x in findings:
        by_sev[x["severity"]] += 1
    by_cat = {}
    for x in findings:
        by_cat[x["category"]] = by_cat.get(x["category"], 0) + 1
    tainted = sum(1 for x in findings if x["tainted"])

    return {
        "schema_version": SCHEMA_VERSION,
        "pyrax_version": PYRAX_VERSION,
        "target": name,
        "stats": {"modules": len(result["modules"]), "functions": len(sources),
                  "edges": sum(len(v) for v in graph.values()),
                  "sinks": sum(len(v) for v in sinks_by_func.values()), "findings": len(findings),
                  "by_severity": by_sev, "by_category": dict(sorted(by_cat.items())),
                  "tainted": tainted, "top_score": findings[0]["score"] if findings else 0,
                  "distintos": {
                      "candidatos": len({(x["entry"], x["sink"]) for x in findings}),
                      "mecanismos": len({x["sink"] for x in findings}),
                      "familias": len(by_cat),
                  },
                  "reach": {"importers": n_importers, "level": reach_label},
                  "c_shadowed": sorted(set(sombreados))},
        "findings": findings,
        "sinks": [dict(s, file=f.rel) for f in facts for s in f.sinks],
        "call_graph": [{"caller": c["caller"], "callee": t, "line": line}
                       for f in facts for c in f.calls for t, line in [(f.resolve(c["caller"], c["callee"]), c["line"])] if t],
        "parse_errors": parse_errors,
        "limitations": list(LIMITATIONS),
    }


def overview(names=None):
    """Métricas agregadas de varios objetivos: volumen, niveles, categorías y lo mejor rankeado."""
    from targets.stdlib.profiles import PROFILES

    names = list(names or PROFILES)
    results = [analyze(n) for n in names]
    lv = {nivel: 0 for nivel in reversed(LEVELS)}
    cats, top = {}, []
    for r in results:
        for k, v in r["stats"]["by_severity"].items():
            lv[k] += v
        for k, v in r["stats"]["by_category"].items():
            cats[k] = cats.get(k, 0) + v
        top.extend(dict(f, target=r["target"]) for f in r["findings"])
    top.sort(key=lambda x: -x["score"])

    return {
        "schema_version": SCHEMA_VERSION,
        "pyrax_version": PYRAX_VERSION,
        "totals": {
            "targets": len(results),
            "modules": sum(r["stats"]["modules"] for r in results),
            "functions": sum(r["stats"]["functions"] for r in results),
            "edges": sum(r["stats"]["edges"] for r in results),
            "sinks": sum(r["stats"]["sinks"] for r in results),
            "findings": len(top),
            "tainted": sum(1 for f in top if f["tainted"]),
        },
        "by_severity": lv,
        "distintos": {
            "candidatos": len({(f["target"], f["entry"], f["sink"]) for f in top}),
            "mecanismos": len({f["sink"] for f in top}),
            "familias": len(cats),
            "altos_mecanismos": len({f["sink"] for f in top if f["severity"] == "alto"}),
            "altos_candidatos": len({(f["target"], f["entry"], f["sink"])
                                      for f in top if f["severity"] == "alto"}),
            "criticos_mecanismos": len({f["sink"] for f in top if f["severity"] == "critico"}),
            "criticos_candidatos": len({(f["target"], f["entry"], f["sink"])
                                         for f in top if f["severity"] == "critico"}),
        },
        "by_category": dict(sorted(cats.items(), key=lambda kv: -kv[1])),
        "targets": [{"name": r["target"], "reach": r["stats"]["reach"],
                     "by_severity": r["stats"]["by_severity"],
                     "findings": r["stats"]["findings"], "tainted": r["stats"]["tainted"],
                     "top_score": r["stats"]["top_score"]} for r in results],
        "top": top[:12],
        "limitations": list(LIMITATIONS),
    }


def render_report(results, title="PYRAX · informe estático"):
    """Informe Markdown legible a partir de uno o más resultados de analyze()."""
    out = [f"# {title}", "",
           "Candidatos detectados por alcanzabilidad estática, ordenados por prioridad. "
           "**No son vulnerabilidades confirmadas**: falta la entrada concreta que dispare cada cadena.",
           "", "Escala de cuatro niveles. `base` es la gravedad del sink en el catálogo; el nivel "
           "final suma el dato del llamador y el alcance del módulo (cuántos módulos de la stdlib lo "
           "importan), y resta cuando un sink crítico se alimenta con datos internos. El techo del "
           "análisis estático es **alto**: una API peligrosa es la superficie donde un fallo se vuelve "
           "grave, no el fallo. Solo la verificación puede confirmar un fallo, y entonces sí sería crítico.",
           "", "| nivel | cuándo |", "|---|---|",
           "| **critico** | solo un fallo confirmado del intérprete: que haga algo incorrecto con "
           "una entrada válida. El análisis estático no emite este nivel |",
           "| **alto** | la cima estática: ejecución de código, shell o deserialización alcanzable con "
           "datos del llamador, o cualquier sink que sume alcance extendido |",
           "| **medio** | destrucción de un archivo, carrera de tiempo, cripto débil, con datos del llamador |",
           "| **bajo** | sinks con datos internos, permisos, o formatos que ya validan rutas |", ""]
    total = {nivel: 0 for nivel in reversed(LEVELS)}
    for r in results:
        for k, v in r["stats"]["by_severity"].items():
            total[k] = total.get(k, 0) + v
    out += ["| objetivo | alcance | funciones | sinks | candidatos | con dato | critico | alto | medio | bajo |",
            "|---|---|---|---|---|---|---|---|---|---|"]
    for r in results:
        s = r["stats"]
        b = s["by_severity"]
        out.append(f"| `{r['target']}` | {s['reach']['level']} ({s['reach']['importers']}) | "
                   f"{s['functions']} | {s['sinks']} | {s['findings']} | {s['tainted']} | "
                   f"{b['critico']} | {b['alto']} | {b['medio']} | {b['bajo']} |")
    out += ["", "Totales: " + ", ".join(f"{k} {v}" for k, v in total.items()), ""]
    for r in results:
        out += [f"## `{r['target']}`", ""]
        if not r["findings"]:
            out += ["Sin candidatos: ninguna función pública alcanza un sink del catálogo.", ""]
            continue
        for f in r["findings"][:40]:
            chain = " → ".join(p.rsplit(".", 1)[-1] for p in f["path"])
            marca = " · **dato del llamador**" if f["tainted"] else ""
            marca += " · dato de atributo" if f.get("via_atributo") else ""
            out.append(f"- **[{f['severity'].upper()}] {f['category']}** · prioridad {f['score']} · "
                       f"`{f['entry']}` ({f['file']}:{f['entry_line']}) → `{f['sink']}` "
                       f"({f['file']}:{f['sink_line']}) · profundidad {f['depth']}{marca}")
            out.append(f"  - cadena: `{chain}`")
            out.append(f"  - {f['note']}")
            out.append(f"  - nivel: base {f['base_severity']} → {f['severity']} ({f['rubric']})")
        if len(r["findings"]) > 40:
            out.append(f"- … y {len(r['findings']) - 40} candidatos más en el JSON")
        out.append("")
    return "\n".join(out)
