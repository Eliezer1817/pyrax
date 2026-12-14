"""Hito 0.3 · Ejecución aislada.

Lanza el código del usuario en un subproceso (`python -I -B`) con directorio temporal,
entorno vacío, límites de CPU/memoria y tiempo de pared. El aislamiento es de contención
(límites + proceso separado), NO un sandbox de seguridad completo: ejecuta solo código propio.
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time

from targets.stdlib.profiles import PROFILES

DRIVER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "driver.py")
MAX_CODE = 4000
DEFAULT_TIMEOUT = 5


class RunError(ValueError):
    pass


def _result(target, code, **kw):
    base = {"schema_version": "0.3", "target": target, "code": code, "ok": False,
            "status": "error", "result": None, "stdout": "", "stderr": "",
            "events": [], "events_truncated": False, "exception": None,
            "duration_ms": 0, "resource": {}, "returncode": None, "limits": {"timeout_s": DEFAULT_TIMEOUT, "mem_mb": 512}}
    base.update(kw)
    return base


def run_code(target, code, timeout=DEFAULT_TIMEOUT, mem_mb=512, max_events=300):
    if target not in PROFILES:
        raise RunError(f"Objetivo no permitido: {target!r}")
    if not isinstance(code, str) or not code.strip():
        raise RunError("El código no puede estar vacío")
    if len(code) > MAX_CODE:
        raise RunError(f"El código supera {MAX_CODE} caracteres")
    timeout = max(1, min(int(timeout), 15))

    tmp = tempfile.mkdtemp(prefix="pyrax-run-")
    job = {"target": target, "code": code, "timeout": timeout, "mem_mb": mem_mb, "max_events": max_events}
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tmp, "TMPDIR": tmp,
           "LANG": "C.UTF-8", "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"}
    t0 = time.perf_counter()
    try:
        proc = subprocess.Popen([sys.executable, "-I", "-B", DRIVER], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=tmp, env=env,
                                start_new_session=True)
        try:
            out, err = proc.communicate(json.dumps(job).encode(), timeout=timeout + 2)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                pass
            out, err = proc.communicate()
            return _result(target, code, status="timeout", duration_ms=int((time.perf_counter() - t0) * 1000),
                           exception={"type": "TimeoutError", "message": f"proceso terminado tras {timeout + 2} s",
                                      "line": None},
                           stderr=err.decode("utf-8", "replace")[-2000:],
                           limits={"timeout_s": timeout, "mem_mb": mem_mb})
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    if proc.returncode != 0 or not out.strip():
        tail = err.decode("utf-8", "replace")[-2000:]
        status = "crash"
        if "MemoryError" in tail or proc.returncode == -9:
            status = "limit"
        return _result(target, code, status=status, stderr=tail, returncode=proc.returncode,
                       duration_ms=int((time.perf_counter() - t0) * 1000),
                       exception={"type": "RuntimeError", "message": "el subproceso no devolvió resultado", "line": None},
                       limits={"timeout_s": timeout, "mem_mb": mem_mb})
    try:
        res = json.loads(out.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return _result(target, code, status="crash", stderr=err.decode("utf-8", "replace")[-2000:],
                       exception={"type": "RuntimeError", "message": "respuesta ilegible del subproceso", "line": None})
    res["target"], res["code"] = target, code
    res["limits"] = {"timeout_s": timeout, "mem_mb": mem_mb}
    res["sandbox"] = "subproceso python -I, cwd temporal, entorno vacío, RLIMIT_CPU/AS/FSIZE"
    return res
