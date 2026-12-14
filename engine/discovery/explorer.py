"""Hito 0.1 · Explorador estructural.

Descubre módulos y símbolos leyendo el código fuente con `ast`.
NUNCA importa ni ejecuta el código objetivo.
"""
import ast
import hashlib
import platform
import re
import sys
import sysconfig
from pathlib import Path

SCHEMA_VERSION = "0.1"
PYRAX_VERSION = "0.1.0"
MAX_FILES = 400
SKIP_DIRS = {"test", "tests", "idlelib", "__pycache__", "site-packages", "turtledemo"}
NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")

BASE_LIMITATIONS = [
    "Solo se detectan definiciones estáticas en el nivel de módulo y de clase; funciones anidadas, "
    "símbolos creados por reflexión, exec/setattr o extensiones nativas no aparecen.",
    "Las definiciones dentro de if/try/with, bucles (for/while) y match se marcan como "
    "condicionales (confidence 0.6).",
    "Las relaciones de llamadas y flujo de datos no se analizan en el hito 0.1.",
]


class TargetError(ValueError):
    pass


def stdlib_root() -> Path:
    return Path(sysconfig.get_paths()["stdlib"])


def locate_stdlib(name: str, root: Path = None):
    """Localiza el fuente de un módulo estándar sin importarlo."""
    if not NAME_RE.match(name):
        raise TargetError(f"Nombre de módulo inválido: {name!r}")
    if name.split(".")[0] not in sys.stdlib_module_names:
        raise TargetError(f"'{name}' no pertenece a la biblioteca estándar")
    return locate_in(name, root or stdlib_root())


def locate_in(name: str, root: Path):
    base = root.joinpath(*name.split("."))
    if (base / "__init__.py").is_file():
        return base / "__init__.py", True
    if base.with_suffix(".py").is_file():
        return base.with_suffix(".py"), False
    raise TargetError(f"'{name}' no tiene código fuente Python (módulo nativo o integrado)")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _Collector:
    def __init__(self, module_name, file, source_lines, symbols, taken):
        self.mod, self.file, self.symbols, self.taken = module_name, file, symbols, taken
        self.imports = []

    def _sid(self, qname, line):
        sid = qname
        if sid in self.taken:
            sid = f"{qname}#{line}"
        self.taken.add(sid)
        return sid

    def _add(self, kind, qname, node, parent, conditional, **extra):
        sid = self._sid(qname, node.lineno)
        self.symbols.append({
            "symbol_id": sid, "module_id": self.mod, "qualified_name": qname, "kind": kind,
            "file": self.file, "line_start": node.lineno,
            "line_end": getattr(node, "end_lineno", node.lineno),
            "parent_id": parent, "confidence": 0.6 if conditional else 1.0,
            "conditional": conditional, **extra,
        })
        return sid

    def visit_body(self, body, parent, prefix, in_class, conditional=False):
        for node in body:
            if isinstance(node, ast.ClassDef):
                sid = self._add("class", f"{prefix}.{node.name}", node, parent, conditional,
                                doc=_doc(node), bases=[_unparse(b) for b in node.bases],
                                decorators=[_unparse(d) for d in node.decorator_list])
                self.visit_body(node.body, sid, f"{prefix}.{node.name}", True, conditional)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._add("method" if in_class else "function", f"{prefix}.{node.name}", node,
                          parent, conditional, doc=_doc(node), signature=_signature(node),
                          is_async=isinstance(node, ast.AsyncFunctionDef),
                          decorators=[_unparse(d) for d in node.decorator_list])
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for t in targets:
                    if isinstance(t, ast.Name):
                        self._add("variable", f"{prefix}.{t.id}", node, parent, conditional)
            elif isinstance(node, ast.Import):
                for a in node.names:
                    self._imp(a.name, [], 0, node, conditional)
            elif isinstance(node, ast.ImportFrom):
                self._imp(node.module or "", [a.name for a in node.names], node.level, node, conditional)
            elif isinstance(node, (ast.If, ast.Try, ast.With)):
                blocks = [node.body]
                if isinstance(node, ast.If):
                    blocks.append(node.orelse)
                elif isinstance(node, ast.Try):
                    blocks += [h.body for h in node.handlers] + [node.orelse, node.finalbody]
                for b in blocks:
                    self.visit_body(b, parent, prefix, in_class, True)
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
                self.visit_body(node.body, parent, prefix, in_class, True)
                self.visit_body(getattr(node, "orelse", []), parent, prefix, in_class, True)
            elif isinstance(node, ast.Match):
                for case in node.cases:
                    self.visit_body(case.body, parent, prefix, in_class, True)

    def _imp(self, module, names, level, node, conditional):
        self.imports.append({"module": module, "names": names, "level": level,
                             "line": node.lineno, "conditional": conditional})


def _unparse(n):
    try:
        return ast.unparse(n)
    except Exception:
        return "?"


def _doc(node):
    d = ast.get_docstring(node)
    return d.strip().split("\n\n")[0][:400] if d else None


def _signature(node):
    sig = f"({_unparse(node.args)})"
    if node.returns is not None:
        sig += f" -> {_unparse(node.returns)}"
    return sig


def _module_files(entry: Path, is_pkg: bool, name: str):
    """Devuelve [(module_name, path, is_package)] del objetivo, determinista."""
    out = [(name, entry, is_pkg)]
    truncated = False
    if is_pkg:
        pkg_dir = entry.parent
        stack = [(pkg_dir, name)]
        while stack:
            d, prefix = stack.pop(0)
            for p in sorted(d.iterdir(), key=lambda x: x.name):
                if p.is_file() and p.suffix == ".py" and p.name != "__init__.py":
                    out.append((f"{prefix}.{p.stem}", p, False))
                elif p.is_dir() and p.name not in SKIP_DIRS and (p / "__init__.py").is_file():
                    out.append((f"{prefix}.{p.name}", p / "__init__.py", True))
                    stack.append((p, f"{prefix}.{p.name}"))
        if len(out) > MAX_FILES:
            out, truncated = out[:MAX_FILES], True
    return out, truncated


def explore(name: str, root: Path, origin: str = "path"):
    """Explora el módulo/paquete `name` bajo `root`."""
    entry, is_pkg = locate_in(name, root)
    files, truncated = _module_files(entry, is_pkg, name)
    limitations = list(BASE_LIMITATIONS)
    if truncated:
        limitations.append(f"Se truncó la exploración a {MAX_FILES} archivos.")
    modules, symbols, taken = [], [], set()
    for mod_name, path, pkg in files:
        data = path.read_bytes()
        rel = path.relative_to(root).as_posix()
        parent = mod_name.rsplit(".", 1)[0] if "." in mod_name else None
        mod = {"module_id": mod_name, "name": mod_name, "file": rel, "sha256": _sha256(data),
               "is_package": pkg, "imports": [], "parse_error": None}
        taken.add(mod_name)
        n_lines = data.count(b"\n") + 1
        symbols.append({"symbol_id": mod_name, "module_id": mod_name, "qualified_name": mod_name,
                        "kind": "package" if pkg else "module", "file": rel, "line_start": 1,
                        "line_end": n_lines, "parent_id": parent if parent in {m[0] for m in files} else None,
                        "confidence": 1.0, "conditional": False, "doc": None})
        try:
            tree = ast.parse(data, filename=rel)
        except (SyntaxError, ValueError) as e:
            mod["parse_error"] = f"{type(e).__name__}: {e}"
            modules.append(mod)
            continue
        symbols[-1]["doc"] = _doc(tree)
        c = _Collector(mod_name, rel, None, symbols, taken)
        c.visit_body(tree.body, mod_name, mod_name, False)
        mod["imports"] = c.imports
        modules.append(mod)
    counts = {}
    for s in symbols:
        counts[s["kind"]] = counts.get(s["kind"], 0) + 1
    return {
        "schema_version": SCHEMA_VERSION,
        "pyrax_version": PYRAX_VERSION,
        "target": {"name": name, "origin": origin, "root": root.as_posix()},
        "python": {"version": platform.python_version(), "implementation": platform.python_implementation()},
        "modules": modules,
        "symbols": symbols,
        "stats": {"modules": len(modules), "symbols": len(symbols), "by_kind": dict(sorted(counts.items()))},
        "limitations": limitations,
    }


def explore_stdlib(name: str):
    locate_stdlib(name)  # valida
    return explore(name, stdlib_root(), origin="stdlib")


def read_source(result: dict, symbol_id: str, max_lines: int = 200):
    """Lee el fragmento de código de un símbolo del resultado (solo archivos bajo root)."""
    sym = next((s for s in result["symbols"] if s["symbol_id"] == symbol_id), None)
    if sym is None:
        raise TargetError("Símbolo desconocido")
    root = Path(result["target"]["root"]).resolve()
    path = (root / sym["file"]).resolve()
    if root not in path.parents:
        raise TargetError("Ruta fuera del objetivo")
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    start, end = sym["line_start"], sym["line_end"]
    shown_end = min(end, start + max_lines - 1)
    return {"symbol_id": symbol_id, "file": sym["file"], "line_start": start, "line_end": end,
            "truncated": shown_end < end, "lines": lines[start - 1:shown_end]}
