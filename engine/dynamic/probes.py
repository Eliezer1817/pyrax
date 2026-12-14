"""Sondas de verificación (hito 0.4).

Cada sonda arma una entrada hostil, ejecuta el candidato en un directorio temporal y
observa una señal concreta. Nada sale del directorio temporal: no se toca el sistema.
"""
import io
import os
import platform
import subprocess
import sys
import tarfile
import tempfile
import threading
import zipfile
from dataclasses import asdict, dataclass
from functools import partial
from pathlib import Path

from engine.static.analyzer import PYRAX_VERSION

VEREDICTOS = ("confirmado", "refutado", "sin ejecutar")
IMPACTOS = ("vulnerabilidad", "comportamiento documentado", "depende del llamador")


@dataclass
class Resultado:
    veredicto: str
    senal: str
    evidencia: str
    impacto: str


@dataclass
class Sonda:
    id: str
    target: str
    categorias: tuple
    pregunta: str
    run: object


def _version():
    return f"{sys.version_info.major}.{sys.version_info.minor}"


def _tar_escape(workdir: Path) -> Resultado:
    """¿Un tar con '../' escribe fuera del destino?"""
    destino = workdir / "destino"
    destino.mkdir()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        datos = b"escapado\n"
        info = tarfile.TarInfo("../fuera.txt")
        info.size = len(datos)
        tf.addfile(info, io.BytesIO(datos))
    buf.seek(0)
    error = None
    try:
        with tarfile.open(fileobj=buf) as tf:
            tf.extractall(destino)
    except Exception as exc:  # el filtro puede rechazar la entrada
        error = f"{type(exc).__name__}: {exc}"
    fuera = workdir / "fuera.txt"
    if fuera.exists():
        return Resultado("confirmado", f"escritura fuera del destino en Python {_version()}",
                         "un tar con '../fuera.txt' extraído sin filter= escribió fuera de destino/",
                         "vulnerabilidad")
    return Resultado("refutado", f"sin escape en Python {_version()}",
                     error or "el filtro descartó la ruta: el archivo quedó dentro de destino/",
                     "vulnerabilidad")


def _zip_escape(workdir: Path) -> Resultado:
    """¿Un zip con '../' escribe fuera del destino?"""
    destino = workdir / "destino_zip"
    destino.mkdir()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../fuera_zip.txt", "escapado\n")
    buf.seek(0)
    with zipfile.ZipFile(buf) as zf:
        zf.extractall(destino)
    fuera = workdir / "fuera_zip.txt"
    dentro = destino / "fuera_zip.txt"
    if fuera.exists():
        return Resultado("confirmado", "escritura fuera del destino", "el archivo escapó de destino_zip/",
                         "vulnerabilidad")
    destino_final = "destino_zip/fuera_zip.txt" if dentro.exists() else "ningún lado"
    return Resultado("refutado", "sin escape",
                     f"zipfile descartó los '..' y escribió en {destino_final}",
                     "vulnerabilidad")


def _shell_injection(workdir: Path) -> Resultado:
    """¿os.popen ejecuta un segundo comando pegado al primero?"""
    with os.popen("printf 'uno\\n'; printf 'PYRAX_SONDA\\n'") as tubo:
        salida = tubo.read()
    if "PYRAX_SONDA" in salida:
        return Resultado("confirmado", "el shell ejecutó el segundo comando",
                         "os.popen('printf uno; printf PYRAX_SONDA') devolvió las dos líneas",
                         "depende del llamador")
    return Resultado("refutado", "el segundo comando no se ejecutó", repr(salida[:80]),
                     "depende del llamador")


def _pickle_rce(workdir: Path) -> Resultado:
    """¿Deserializar un pickle ejecuta código? Se prueba en un proceso aparte."""
    marca = workdir / "pickle_ejecutado"
    guion = (
        "import os, pickle\n"
        "class Carga:\n"
        "    def __reduce__(self):\n"
        f"        return (os.system, ('touch {marca.as_posix()}',))\n"
        "pickle.loads(pickle.dumps(Carga()))\n"
    )
    proc = subprocess.run([sys.executable, "-c", guion], capture_output=True, text=True,
                          timeout=30, cwd=str(workdir))
    if marca.exists():
        return Resultado("confirmado", "deserializar ejecutó el comando de la carga",
                         "pickle.loads de un objeto con __reduce__ creó el archivo marcador",
                         "comportamiento documentado")
    return Resultado("refutado", "la carga no se ejecutó",
                     (proc.stderr or "").strip()[:200] or "sin marca", "comportamiento documentado")


def _cgi_exec(workdir: Path) -> Resultado:
    """¿Una petición HTTP ejecuta un archivo vía CGI?"""
    import http.server
    import socketserver
    import urllib.request

    clase = workdir / "cgi-bin"
    clase.mkdir()
    workdir.chmod(0o755)   # run_cgi baja a `nobody`: el directorio debe ser atravesable
    clase.chmod(0o755)
    guion = clase / "echo.py"
    guion.write_text("#!/usr/bin/env python3\n"
                     "print('Content-Type: text/plain')\nprint()\n"
                     "print('PYRAX_SONDA')\n", encoding="utf-8")
    guion.chmod(0o755)

    class Servidor(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    srv = Servidor(("127.0.0.1", 0),
                   partial(http.server.CGIHTTPRequestHandler, directory=str(workdir)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_port}/cgi-bin/echo.py"
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            cuerpo = resp.read().decode()
    except Exception as exc:
        return Resultado("refutado", "la petición no ejecutó el archivo",
                         f"{type(exc).__name__}: {exc}", "comportamiento documentado")
    finally:
        srv.shutdown()
        srv.server_close()
    if "PYRAX_SONDA" in cuerpo:
        return Resultado("confirmado", "una petición GET ejecutó el archivo",
                         f"GET {url} devolvió la salida del script", "comportamiento documentado")
    return Resultado("refutado", "la petición no ejecutó el archivo", repr(cuerpo[:80]),
                     "comportamiento documentado")


SONDAS = [
    Sonda("tar-escape", "tarfile", ("rutas",),
          "¿un tar con '../' escribe fuera del destino?", _tar_escape),
    Sonda("zip-escape", "zipfile", ("rutas",),
          "¿un zip con '../' escribe fuera del destino?", _zip_escape),
    Sonda("shell-injection", "os", ("shell",),
          "¿os.popen ejecuta un segundo comando pegado al primero?", _shell_injection),
    Sonda("pickle-rce", "pickle", ("deserializacion",),
          "¿deserializar un pickle ejecuta código?", _pickle_rce),
    Sonda("cgi-exec", "http", ("shell",),
          "¿una petición HTTP ejecuta un archivo vía CGI?", _cgi_exec),
]


def verify(targets=None):
    """Corre las sondas sobre los candidatos y devuelve veredictos con evidencia."""
    from engine.static.analyzer import analyze
    from targets.stdlib.profiles import PROFILES

    nombres = list(targets or PROFILES)
    resultados, sin_sonda = [], []
    for nombre in nombres:
        r = analyze(nombre)
        cubiertas = set()
        for sonda in SONDAS:
            if sonda.target != nombre:
                continue
            candidatos = [f for f in r["findings"] if f["category"] in sonda.categorias]
            if not candidatos:
                continue
            cubiertas |= set(sonda.categorias)
            with tempfile.TemporaryDirectory() as tmp:
                try:
                    res = sonda.run(Path(tmp))
                except Exception as exc:  # una sonda rota no debe tumbar la verificación
                    res = Resultado("sin ejecutar", "la sonda no pudo correr",
                                    f"{type(exc).__name__}: {exc}", "vulnerabilidad")
            resultados.append({
                "target": nombre, "sonda": sonda.id, "pregunta": sonda.pregunta,
                "categorias": list(sonda.categorias), "candidatos": len(candidatos),
                "sinks": sorted({f["sink"] for f in candidatos}),
                "veredicto": res.veredicto, "senal": res.senal,
                "evidencia": res.evidencia, "impacto": res.impacto,
            })
        pendientes = {}
        for f in r["findings"]:
            if f["category"] not in cubiertas:
                pendientes[f["category"]] = pendientes.get(f["category"], 0) + 1
        if pendientes:
            sin_sonda.append({"target": nombre, "categorias": pendientes})

    resumen = {"sondas": len(resultados)}
    for v in VEREDICTOS:
        resumen[v] = sum(1 for x in resultados if x["veredicto"] == v)
    return {
        "schema_version": "0.4", "pyrax_version": PYRAX_VERSION,
        "python": platform.python_version(),
        "resumen": resumen, "resultados": resultados, "sin_sonda": sin_sonda,
        "limitations": [
            "Una sonda confirma que el mecanismo ocurre, no que haya una vulnerabilidad: "
            "el campo 'impacto' dice si es comportamiento documentado, depende del llamador "
            "o es un fallo.",
            "Los veredictos dependen del intérprete: en tarfile el escape se cierra desde 3.14.",
            "Las categorías sin sonda quedan como no concluyentes y se listan aparte.",
        ],
    }


def render_verify(result):
    """Informe Markdown de la verificación."""
    out = ["# PYRAX · verificación de candidatos (hito 0.4)", "",
           f"Python {result['python']} · {result['resumen']['sondas']} sondas · "
           f"confirmadas {result['resumen']['confirmado']} · refutadas {result['resumen']['refutado']}", "",
           "Cada sonda arma la entrada hostil, ejecuta el candidato en un directorio temporal y "
           "observa una señal. Confirmar el mecanismo no equivale a una vulnerabilidad: eso lo dice "
           "la columna de impacto.", "",
           "| objetivo | categoría | candidatos | veredicto | señal | impacto |",
           "|---|---|---|---|---|---|"]
    for r in result["resultados"]:
        out.append(f"| `{r['target']}` | {', '.join(r['categorias'])} | {r['candidatos']} | "
                   f"**{r['veredicto']}** | {r['senal']} | {r['impacto']} |")
    out.append("")
    for r in result["resultados"]:
        out.append(f"### {r['target']} · {r['sonda']}")
        out.append("")
        out.append(f"- pregunta: {r['pregunta']}")
        out.append(f"- evidencia: {r['evidencia']}")
        out.append(f"- veredicto: **{r['veredicto']}** ({r['impacto']})")
        out.append("")
    if result["sin_sonda"]:
        out.append("## Categorías sin sonda (no concluyentes)")
        out.append("")
        for x in result["sin_sonda"]:
            detalle = ", ".join(f"{k} {v}" for k, v in sorted(x["categorias"].items()))
            out.append(f"- `{x['target']}`: {detalle}")
        out.append("")
    return "\n".join(out)
