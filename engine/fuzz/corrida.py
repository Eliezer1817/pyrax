"""Corre los casos hostiles y clasifica el resultado.

La regla aplicada al fuzzing: si el intérprete muere, es un fallo de verdad y va crítico.
Si se cuelga, o se rompe con una excepción que el parser no debería lanzar, va alto. Si
rechaza la entrada con la excepción que documenta, no hay nada que reportar: eso es el
parser haciendo su trabajo.
"""

import os
import re
import resource
import shutil
import subprocess
import sys
import tempfile
import time

from engine.fuzz.casos import CASOS

# excepciones que significan "la entrada no era válida": el parser hizo su trabajo
ESPERADAS = {
    "ValueError", "TypeError", "OverflowError", "UnicodeError", "UnicodeDecodeError",
    "UnicodeEncodeError", "UnicodeTranslateError", "RecursionError", "MemoryError",
    "JSONDecodeError", "Error", "ParseError", "BadZipFile", "TarError", "ReadError",
    "CompressionError", "BadGzipFile", "HeaderError", "InvalidFileException", "Error",
    "MissingSectionHeaderError", "DuplicateOptionError", "DuplicateSectionError",
    "NoSectionError", "NoOptionError", "ParsingError", "InterpolationError",
    "UnicodeError", "idna.IDNAError", "InvalidURL", "Defect", "KeyError", "IndexError",
}
# tipos que delatan un parser mal protegido: no son "entrada inválida", son un hueco
SOSPECHOSAS = {"SystemError", "AssertionError", "AttributeError", "struct.error",
               "OSError", "IOError", "EOFError", "ZeroDivisionError", "StopIteration",
               "RuntimeError", "BufferError", "LookupError", "NotImplementedError"}
SEÑALES = {-11: "SIGSEGV", -6: "SIGABRT", -4: "SIGILL", -7: "SIGBUS", -8: "SIGFPE"}


def ejecutar(code, timeout=3, mem_mb=512):
    """Corre el caso crudo, sin el trazador del runner dinámico.

    El driver de 0.3 instrumenta cada evento para poder mostrar la traza, y con entradas de
    megabytes ese trazado pesa más que el parser: dos "cuelgues" que aparecieron así eran
    instrumentación, no comportamiento del objetivo. Acá se mide el parser.
    """
    tmp = tempfile.mkdtemp(prefix="pyrax-fuzz-")
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tmp, "TMPDIR": tmp,
           "LANG": "C.UTF-8", "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"}

    def limites():
        resource.setrlimit(resource.RLIMIT_AS, (mem_mb * 1024 * 1024,) * 2)
        resource.setrlimit(resource.RLIMIT_CPU, (timeout + 1,) * 2)
        resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024 * 1024,) * 2)
        os.setsid()

    t0 = time.perf_counter()
    try:
        proc = subprocess.run([sys.executable, "-I", "-B", "-c", code], cwd=tmp, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=timeout, preexec_fn=limites)
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "returncode": None, "exception": {"type": "TimeoutError"},
                "stderr": "", "duration_ms": int((time.perf_counter() - t0) * 1000)}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    dur = int((time.perf_counter() - t0) * 1000)
    err = proc.stderr.decode("utf-8", "replace")
    if proc.returncode is not None and proc.returncode < 0:
        # muerte por señal: un proceso que no puede terminar solo es un crash, sin discusión
        return {"status": "crash", "returncode": proc.returncode,
                "exception": {"type": SEÑALES.get(proc.returncode, "signal")},
                "stderr": err[-400:], "duration_ms": dur}
    if proc.returncode == 0:
        return {"status": "ok", "returncode": 0, "exception": None, "stderr": err, "duration_ms": dur}
    if proc.returncode == -9 or "MemoryError" in err:
        return {"status": "limit", "returncode": proc.returncode,
                "exception": {"type": "MemoryError"}, "stderr": err[-400:], "duration_ms": dur}
    if "Fatal Python error" in err:
        return {"status": "crash", "returncode": proc.returncode,
                "exception": {"type": "fatal"}, "stderr": err[-400:], "duration_ms": dur}
    tipos = re.findall(r"^([A-Za-z_][\w.]*(?:Error|Exception|Interrupt)):", err, re.M)
    return {"status": "error", "returncode": proc.returncode,
            "exception": {"type": tipos[-1] if tipos else ""}, "stderr": err[-400:], "duration_ms": dur}


def clasificar(res):
    """(veredicto, severidad o None)."""
    estado = res.get("status")
    if estado == "crash":
        return "crash", "critico"
    if estado == "timeout":
        return "cuelgue", "alto"
    if estado == "limit":
        return "limite", None
    if estado == "ok":
        return "acepta", None
    tipo = (res.get("exception") or {}).get("type", "")
    if tipo in SOSPECHOSAS:
        return "error_interno", "alto"
    if tipo in ESPERADAS or tipo.endswith(("Error", "Exception", "Interrupt")):
        # una excepción del propio módulo es la entrada rechazada, no un hueco
        return "rechazo", None
    return "error_interno", "alto"


def _senal(res):
    codigo = res.get("returncode")
    if codigo in SEÑALES:
        return f"{SEÑALES[codigo]} ({codigo})"
    if codigo is not None and codigo > 0:
        return f"salida {codigo}"
    return ""


def correr(casos=None, timeout=3, solo=None, ids=None, dir_repro=None):
    """Una corrida de fuzzing. Devuelve resultados, hallazgos y resumen."""
    lista = [c for c in (casos or CASOS)
             if (not solo or c.target in solo) and (not ids or c.id in ids)]
    resultados = []
    for caso in lista:
        res = ejecutar(caso.codigo, timeout=timeout)
        veredicto, severidad = clasificar(res)
        fila = {
            "caso": caso.id, "target": caso.target, "categoria": caso.categoria,
            "pregunta": caso.pregunta, "veredicto": veredicto, "severidad": severidad,
            "excepcion": (res.get("exception") or {}).get("type", ""),
            "senal": _senal(res), "duration_ms": res.get("duration_ms", 0),
            "stderr": (res.get("stderr") or "")[-400:],
        }
        resultados.append(fila)
        if severidad and dir_repro:
            from pathlib import Path
            carpeta = Path(dir_repro) / "repro"
            carpeta.mkdir(parents=True, exist_ok=True)
            (carpeta / f"{caso.id}.py").write_text(
                f"# {caso.pregunta}\n# veredicto: {veredicto} · objetivo: {caso.target}\n"
                f"# reproducción: python {caso.id}.py\n{caso.codigo}\n", encoding="utf-8")

    hallazgos = [r for r in resultados if r["severidad"]]
    resumen = {"casos": len(resultados), "hallazgos": len(hallazgos),
               "crash": sum(1 for r in resultados if r["veredicto"] == "crash"),
               "cuelgue": sum(1 for r in resultados if r["veredicto"] == "cuelgue"),
               "error_interno": sum(1 for r in resultados if r["veredicto"] == "error_interno"),
               "rechazo": sum(1 for r in resultados if r["veredicto"] == "rechazo"),
               "acepta": sum(1 for r in resultados if r["veredicto"] == "acepta"),
               "limite": sum(1 for r in resultados if r["veredicto"] == "limite")}
    return {"resumen": resumen, "resultados": resultados, "hallazgos": hallazgos}


def render_fuzz(corrida, python=None):
    """Informe Markdown de una corrida de fuzzing."""
    r = corrida["resumen"]
    out = ["# PYRAX · fuzzing dirigido", "",
           f"Python {python or ''} · {r['casos']} casos · {r['hallazgos']} hallazgos", "",
           "Un **crash** es un fallo del intérprete: debería rechazar la entrada, no morir. Va "
           "crítico. Un **cuelgue** o un **error interno** (una excepción que el parser no "
           "documenta) van alto. Un **rechazo** es el parser haciendo su trabajo.", ""]
    if corrida["hallazgos"]:
        out += ["| caso | objetivo | veredicto | nivel | señal | excepción |", "|---|---|---|---|---|---|"]
        for h in corrida["hallazgos"]:
            out.append(f"| `{h['caso']}` | `{h['target']}` | {h['veredicto']} | {h['severidad']} | "
                       f"{h['senal']} | {h['excepcion']} |")
        out.append("")
    else:
        out += ["## Sin hallazgos", "",
                "Ningún caso hizo morir, colgar ni romper de forma rara al intérprete.", ""]
    out += ["## Reparto", "", f"- crash: {r['crash']}", f"- cuelgue: {r['cuelgue']}",
            f"- error interno: {r['error_interno']}", f"- rechazo esperado: {r['rechazo']}",
            f"- acepta la entrada: {r['acepta']}", f"- límite del runner: {r['limite']}", ""]
    out += ["## Límites", "",
            "- 22 casos escritos a mano contra clases de fallo conocidas: encuentran lo que se "
            "les parece, no lo que no se le ocurrió a quien los escribió.",
            "- El runner corta a los 3 s y 512 MB: un cuelgue más lento que eso aparece como "
            "cuelgue igual, pero un consumo moderado no se mide.",
            "- Los casos viven en el subproceso: si el intérprete muere, el índice impreso en "
            "stderr dice qué variante fue."]
    return "\n".join(out) + "\n"
