"""Barrido: recorre objetivos, guarda lo encontrado y compara con la vuelta anterior.

Pensado para correr solo mientras nadie mira: no depende de la red, no usa librerías
externas, tolera que un objetivo falle y no repite en el registro lo que ya estaba.
"""

import json
import platform
import sys
import time
import traceback
from datetime import datetime
from pathlib import Path

from engine.discovery.explorer import TargetError
from engine.static.analyzer import analyze
from targets.stdlib.profiles import PROFILES

SCHEMA = "0.6"
DIR_POR_DEFECTO = Path("runs")
NIVELES = ["bajo", "medio", "alto", "critico"]


def objetivos(todos=False, solo=None):
    """Lista de objetivos: los perfiles, todos los módulos de la stdlib, o los que se pidan."""
    if solo:
        return list(solo)
    if not todos:
        return list(PROFILES)
    nombres = {n for n in getattr(sys, "stdlib_module_names", ()) if not n.startswith("_")}
    nombres |= set(PROFILES)          # incluye los punteados, que no están en esa lista
    return sorted(nombres)


def clave(f):
    """Identidad estable de un candidato entre vueltas."""
    return "|".join(str(f[k]) for k in ("target", "entry", "sink", "severity"))


def _leer_registro(ruta):
    """Claves ya guardadas, para no repetirlas en cada vuelta."""
    vistas = set()
    if not ruta.exists():
        return vistas
    for linea in ruta.read_text(encoding="utf-8").splitlines():
        try:
            vistas.add(clave(json.loads(linea)))
        except (ValueError, KeyError):
            continue
    return vistas


def _ultimo_resumen(dir_salida):
    """Resumen de la vuelta anterior, para saber qué cambió."""
    previos = sorted(p for p in dir_salida.glob("*/resumen.json")) if dir_salida.exists() else []
    if not previos:
        return None
    try:
        return json.loads(previos[-1].read_text(encoding="utf-8"))
    except ValueError:
        return None


def barrer(objetivos=None, sondas=True, oraculos=True, dir_salida=DIR_POR_DEFECTO,
           desde="alto", progreso=None, fuzz=False):
    """Una vuelta completa. Devuelve el resumen y deja JSON, registro e informe en disco."""
    dir_salida = Path(dir_salida)
    dir_salida.mkdir(parents=True, exist_ok=True)
    registro = dir_salida / "hallazgos.jsonl"
    ya_vistos = _leer_registro(registro)
    previo = _ultimo_resumen(dir_salida)

    inicio = datetime.now()
    t0 = time.time()
    nombres = list(objetivos or PROFILES)
    filas, errores, nativos, por_objetivo = [], [], [], []

    for i, nombre in enumerate(nombres, 1):
        if progreso:
            progreso(f"[{i}/{len(nombres)}] {nombre}")
        try:
            r = analyze(nombre)
        except TargetError as exc:                   # módulo en C: no hay código Python que leer
            nativos.append({"objetivo": nombre, "motivo": str(exc)})
            por_objetivo.append({"objetivo": nombre, "estado": "nativo", "candidatos": 0})
            continue
        except Exception as exc:                     # un objetivo roto no tumba el barrido
            errores.append({"objetivo": nombre, "error": f"{type(exc).__name__}: {exc}",
                            "traza": traceback.format_exc(limit=2)})
            por_objetivo.append({"objetivo": nombre, "estado": "error", "candidatos": 0})
            continue
        filas += [dict(f, target=r["target"]) for f in r["findings"]
                  if NIVELES.index(f["severity"]) >= NIVELES.index(desde)]
        por_objetivo.append({
            "objetivo": r["target"], "estado": "ok",
            "modulos": r["stats"]["modules"], "funciones": r["stats"]["functions"],
            "candidatos": r["stats"]["findings"],
            "por_nivel": r["stats"]["by_severity"],
            "alcance": r["stats"]["reach"],
        })

    fz = {"hallazgos": [], "resumen": {}}
    if fuzz:
        try:
            from engine.fuzz.casos import CASOS
            from engine.fuzz.corrida import correr as correr_fuzz
            from engine.fuzz.mutador import casos as casos_mutados
            fz = correr_fuzz(list(CASOS) + casos_mutados(200), timeout=4)
        except Exception as exc:
            errores.append({"objetivo": "fuzz", "error": f"{type(exc).__name__}: {exc}",
                            "traza": traceback.format_exc(limit=2)})
        for h in fz["hallazgos"]:
            filas.append({"target": h["target"], "entry": h["caso"], "sink": h["veredicto"],
                          "severity": h["severidad"], "category": "fuzzing",
                          "score": 12.0 if h["severidad"] == "critico" else 8.0,
                          "rubric": h["pregunta"], "tainted": True,
                          "note": h["senal"] or h["excepcion"]})

    criticos = [f for f in filas if f["severity"] == "critico"]
    altos = [f for f in filas if f["severity"] == "alto"]
    nuevos = [f for f in filas if clave(f) not in ya_vistos]

    # el registro solo crece con lo que no estaba
    with registro.open("a", encoding="utf-8") as fh:
        for f in nuevos:
            fh.write(json.dumps({
                "fecha": inicio.isoformat(timespec="seconds"), "python": platform.python_version(),
                "target": f["target"], "entry": f["entry"], "sink": f["sink"],
                "severity": f["severity"], "category": f["category"], "score": f["score"],
                "rubric": f["rubric"],
            }, ensure_ascii=False) + "\n")

    sondas_res = _correr_sondas(nombres) if sondas else []
    orac_res = _correr_oraculos() if oraculos else None

    resumen = {
        "schema_version": SCHEMA, "pyrax_version": _version(),
        "python": platform.python_version(),
        "inicio": inicio.isoformat(timespec="seconds"),
        "fin": datetime.now().isoformat(timespec="seconds"),
        "duracion_s": round(time.time() - t0, 1),
        "objetivos": por_objetivo,
        "desde": desde,
        "resumen": {
            "objetivos": len(nombres),
            "ok": sum(1 for o in por_objetivo if o["estado"] == "ok"),
            "nativos": len(nativos),
            "con_error": len(errores),
            "criticos": len(criticos),
            "altos": len(altos),
            "mecanismos_altos": len({f["sink"] for f in altos}),
            "nuevos": len(nuevos),
            "sondas_confirmadas": sum(1 for s in sondas_res if s["veredicto"] == "confirmado"),
            "sondas_refutadas": sum(1 for s in sondas_res if s["veredicto"] == "refutado"),
            "oraculos_falla": (orac_res or {}).get("resumen", {}).get("falla", 0),
            "fuzz_hallazgos": len(fz["hallazgos"]),
        },
        "criticos": [_fila(f) for f in criticos],
        "altos": [_fila(f) for f in altos],
        "nuevos": [_fila(f) for f in nuevos],
        "sondas": sondas_res,
        "oraculos": (orac_res or {}).get("resumen"),
        "errores": errores,
        "nativos": nativos,
        "cambios": _cambios(previo, sondas_res, nuevos),
        "limitations": [
            "El barrido acumula candidatos y mecanismos confirmados, no vulnerabilidades: "
            "crítico exige un fallo confirmado del intérprete y el análisis estático no llega ahí.",
            "Un objetivo sin archivo .py (núcleo en C) aparece con cero funciones: no es una "
            "garantía de que esté limpio, es que no hay código Python que leer.",
        ],
    }

    marca = inicio.strftime("%Y%m%d-%H%M%S")
    carpeta, n = dir_salida / marca, 1
    while carpeta.exists():          # dos vueltas en el mismo segundo no se pisan
        n += 1
        carpeta = dir_salida / f"{marca}-{n}"
    carpeta.mkdir(parents=True, exist_ok=True)
    (carpeta / "resumen.json").write_text(
        json.dumps(resumen, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (carpeta / "informe.md").write_text(render(resumen), encoding="utf-8")
    resumen["carpeta"] = str(carpeta)
    return resumen


def _version():
    try:
        from engine import __version__ as v
        return v
    except Exception:
        return "0.0.0"


def _fila(f):
    return {"target": f["target"], "entry": f["entry"], "sink": f["sink"],
            "severity": f["severity"], "category": f["category"], "score": f["score"],
            "tainted": f.get("tainted", False), "rubric": f.get("rubric", ""),
            "note": f.get("note", "")}


def _correr_sondas(nombres):
    """Sondas sobre los objetivos que tengan alguna, sin que un fallo corte el barrido."""
    try:
        from engine.dynamic.probes import verify
        con_sonda = [n for n in nombres if n in {s.target for s in _sondas()}]
        if not con_sonda:
            return []
        r = verify(con_sonda)
        return [{"target": x["target"], "sonda": x["sonda"], "veredicto": x["veredicto"],
                 "senal": x["senal"], "impacto": x["impacto"], "candidatos": x["candidatos"]}
                for x in r["resultados"]]
    except Exception as exc:
        return [{"target": "-", "sonda": "verify", "veredicto": "sin ejecutar",
                 "senal": f"{type(exc).__name__}: {exc}", "impacto": "error", "candidatos": 0}]


def _sondas():
    from engine.dynamic.probes import SONDAS
    return SONDAS


def _correr_oraculos():
    try:
        from engine.oracles.banco import run
        return run()
    except Exception as exc:
        return {"resumen": {"falla": 0, "cumple": 0, "no aplica": 0, "sondas": 0},
                "error": f"{type(exc).__name__}: {exc}"}


def _cambios(previo, sondas_res, nuevos):
    """Qué cambió respecto de la vuelta anterior."""
    if not previo:
        return {"primera_vuelta": True}
    antes = {s["sonda"]: s["veredicto"] for s in previo.get("sondas", [])}
    cambios = [f"{s['sonda']}: {antes.get(s['sonda'], 'sin dato')} → {s['veredicto']}"
               for s in sondas_res if antes.get(s["sonda"]) not in (None, s["veredicto"])]
    prev_altos = len(previo.get("altos", []))
    return {
        "primera_vuelta": False,
        "vuelta_anterior": previo.get("inicio"),
        "altos_antes": prev_altos,
        "altos_ahora": prev_altos + len(nuevos),
        "nuevos": len(nuevos),
        "sondas_cambiadas": cambios,
    }


def render(res):
    """Informe Markdown de una vuelta."""
    r = res["resumen"]
    out = ["# PYRAX · barrido", "",
           f"{res['inicio']} · Python {res['python']} · {res['duracion_s']} s · "
           f"{r['objetivos']} objetivos · {r['ok']} analizados · {r['nativos']} nativos sin código "
           f"Python · {r['con_error']} con error", ""]

    if r["criticos"]:
        out += [f"## Críticos: {r['criticos']}", ""]
        for f in res["criticos"]:
            out.append(f"- `{f['target']}` · `{f['entry']}` → `{f['sink']}` · {f['rubric']}")
        out.append("")
    else:
        out += ["## Críticos: 0", "",
                "Ningún fallo confirmado del intérprete. Crítico se reserva para eso: una API "
                "peligrosa alcanzable con datos del llamador es alto, porque es la superficie donde "
                "un fallo se vuelve grave, no el fallo.", ""]

    out += [f"## Cima estática: {r['altos']} altos en {r['mecanismos_altos']} mecanismos", ""]
    if res["altos"]:
        out += ["| objetivo | entrada | sink | prioridad | categoría |", "|---|---|---|---|---|"]
        for f in sorted(res["altos"], key=lambda x: -x["score"])[:25]:
            out.append(f"| `{f['target']}` | `{f['entry']}` | `{f['sink']}` | {f['score']} | "
                       f"{f['category']} |")
        if len(res["altos"]) > 25:
            out.append(f"| … | {len(res['altos']) - 25} más | | | |")
        out.append("")

    if res["nuevos"]:
        out += [f"## Nuevo en esta vuelta: {r['nuevos']}", ""]
        for f in res["nuevos"][:20]:
            out.append(f"- `{f['target']}` · `{f['entry']}` → `{f['sink']}` · {f['severity']}")
        out.append("")
    else:
        out += ["## Nuevo en esta vuelta: nada", "",
                "Todo lo encontrado ya estaba en el registro.", ""]

    if res["sondas"]:
        out += ["## Sondas", "", "| sonda | objetivo | veredicto | señal |", "|---|---|---|---|"]
        for s in res["sondas"]:
            out.append(f"| {s['sonda']} | `{s['target']}` | {s['veredicto']} | {s['senal'][:80]} |")
        out.append("")

    if res.get("oraculos"):
        o = res["oraculos"]
        out += [f"## Oráculos: {o.get('cumple', 0)} cumplen · {o.get('falla', 0)} fallan · "
                f"{o.get('no aplica', 0)} no aplican", ""]

    cam = res.get("cambios") or {}
    if cam.get("primera_vuelta"):
        out += ["## Cambios", "", "Primera vuelta: no hay con qué comparar.", ""]
    elif cam.get("sondas_cambiadas"):
        out += ["## Cambios", ""] + [f"- {c}" for c in cam["sondas_cambiadas"]] + [""]

    if res.get("nativos"):
        out += [f"## Nativos sin código Python: {len(res['nativos'])}", "",
                "El núcleo en C queda fuera del análisis: no es que estén limpios, es que no hay "
                ".py que leer. " + ", ".join(f"`{n['objetivo']}`" for n in res["nativos"][:12])
                + (" …" if len(res["nativos"]) > 12 else ""), ""]

    if res.get("resumen", {}).get("fuzz_hallazgos") is not None and res["resumen"]["fuzz_hallazgos"]:
        out += [f"## Fuzzing: {res['resumen']['fuzz_hallazgos']} hallazgos", ""]
    if res["errores"]:
        out += [f"## Objetivos con error: {len(res['errores'])}", ""]
        for e in res["errores"][:15]:
            out.append(f"- `{e['objetivo']}`: {e['error']}")
        out.append("")

    out += ["## Límites", ""] + [f"- {x}" for x in res["limitations"]]
    return "\n".join(out) + "\n"
