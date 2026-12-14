"""Proceso hijo de PYRAX: ejecuta código del usuario aislado y captura eventos.

Se lanza con `python -I -B driver.py` desde un directorio temporal, con límites de
CPU/memoria/tamaño de archivo. Recibe un trabajo JSON por stdin y escribe el resultado
JSON por stdout. Nunca escribe en el repositorio.
"""
import ast
import contextlib
import importlib
import io
import json
import os
import resource
import signal
import sys
import time
import traceback

MAX_TEXT = 20000


def _limits(timeout, mem_mb):
    for what, val in (
        (resource.RLIMIT_CPU, (int(timeout) + 1, int(timeout) + 2)),
        (resource.RLIMIT_AS, (mem_mb * 1024 * 1024,) * 2),
        (resource.RLIMIT_FSIZE, (16 * 1024 * 1024,) * 2),
        (resource.RLIMIT_NOFILE, (128, 128)),
        (resource.RLIMIT_CORE, (0, 0)),
    ):
        try:
            resource.setrlimit(what, val)
        except (ValueError, OSError):
            pass


def _clip(text):
    return text if len(text) <= MAX_TEXT else text[:MAX_TEXT] + "\n… (truncado)"


def main():
    job = json.load(sys.stdin)
    target, code = job["target"], job["code"]
    timeout, max_events = float(job.get("timeout", 5)), int(job.get("max_events", 300))
    _limits(timeout, int(job.get("mem_mb", 512)))

    home = os.getcwd()
    for k in list(os.environ):
        os.environ.pop(k, None)
    os.environ.update({"HOME": home, "TMPDIR": home, "LANG": "C.UTF-8", "PYTHONIOENCODING": "utf-8"})
    if sys.path and sys.path[0] and os.path.isdir(sys.path[0]):
        sys.path.pop(0)

    started = time.perf_counter()
    events, state = [], {"truncated": False, "max": max_events}
    roots = []

    def add(ev, frame, extra=None):
        if len(events) >= state["max"]:
            state["truncated"] = True
            return
        d, f = 0, frame.f_back
        while f is not None and d < 40:
            d, f = d + 1, f.f_back
        e = {"event": ev, "func": frame.f_code.co_name,
             "file": os.path.basename(frame.f_code.co_filename), "line": frame.f_lineno, "depth": d}
        if extra:
            e.update(extra)
        events.append(e)

    def tracer(frame, ev, arg):
        fn = frame.f_code.co_filename
        if not (fn == "<pyrax>" or any(fn.startswith(r) for r in roots)):
            return None
        if ev == "call":
            add("call", frame)
        elif ev == "return":
            add("return", frame)
        elif ev == "exception":
            add("exception", frame, {"type": arg[0].__name__})
        return tracer

    out, err = io.StringIO(), io.StringIO()
    result, exc, status = None, None, "ok"

    def _alarm(signum, frame):
        raise TimeoutError(f"tiempo límite de {timeout:g} s excedido")

    signal.signal(signal.SIGALRM, _alarm)
    signal.alarm(max(1, int(timeout)))

    try:
        module = importlib.import_module(target)
        mf = getattr(module, "__file__", None)
        if mf:
            roots.append(os.path.dirname(os.path.abspath(mf)) + os.sep)
        ns = {"m": module, "__name__": "__pyrax__"}
        for k in dir(module):
            if not k.startswith("_"):
                ns.setdefault(k, getattr(module, k))
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            sys.settrace(tracer)
            try:
                tree = ast.parse(code, mode="eval")
                result = eval(compile(tree, "<pyrax>", "eval"), ns)
            except SyntaxError:
                exec(compile(code, "<pyrax>", "exec"), ns)
                result = ns.get("resultado")
            finally:
                sys.settrace(None)
    except TimeoutError as e:
        status, exc = "timeout", {"type": "TimeoutError", "message": str(e), "line": None}
    except BaseException as e:  # noqa: BLE001 - se reporta como evidencia
        tb = traceback.extract_tb(e.__traceback__)
        frame = next((t for t in reversed(tb) if t.filename == "<pyrax>"), tb[-1] if tb else None)
        exc = {"type": type(e).__name__, "message": str(e)[:2000],
               "line": frame.lineno if frame else None,
               "file": os.path.basename(frame.filename) if frame else None}
        status = "error"
    finally:
        signal.alarm(0)
        sys.settrace(None)

    usage = resource.getrusage(resource.RUSAGE_SELF)
    payload = {
        "schema_version": "0.3",
        "status": status,
        "ok": status == "ok",
        "result": _clip(repr(result)) if status == "ok" else None,
        "stdout": _clip(out.getvalue()),
        "stderr": _clip(err.getvalue()),
        "events": events,
        "events_truncated": state["truncated"],
        "exception": exc,
        "duration_ms": int((time.perf_counter() - started) * 1000),
        "resource": {"cpu_ms": int((usage.ru_utime + usage.ru_stime) * 1000),
                     "max_rss_mb": round(usage.ru_maxrss / 1024, 1)},
    }
    json.dump(payload, sys.stdout, ensure_ascii=False)


if __name__ == "__main__":
    main()
