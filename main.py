#!/usr/bin/env python3
"""PYRAX · CLI mínima (hito 0.1)."""
import argparse
import json
import sys
import time

from engine.discovery.explorer import TargetError, explore_stdlib
from targets.stdlib.profiles import PROFILES, list_profiles


def main(argv=None):
    p = argparse.ArgumentParser(prog="pyrax", description="PYRAX · Python Runtime & Analysis eXplorer")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("targets", help="Lista los objetivos iniciales")
    e = sub.add_parser("explore", help="Explora un módulo de la biblioteca estándar y emite JSON")
    e.add_argument("target")
    e.add_argument("--out", help="Archivo de salida (por defecto stdout)")
    e.add_argument("--compact", action="store_true")
    an = sub.add_parser("analyze", help="Grafo de llamadas y alcanzabilidad a sinks (hito 0.2)")
    an.add_argument("target")
    an.add_argument("--out", help="Archivo de salida (por defecto stdout)")
    an.add_argument("--compact", action="store_true")
    an.add_argument("--report", help="Escribe además un informe Markdown en esta ruta")
    an.add_argument("--tainted", action="store_true",
                    help="Solo candidatos cuyo argumento se deriva de un parámetro de la entrada")
    c = sub.add_parser("criticals", help="Lista los candidatos críticos de todos los objetivos")
    c.add_argument("--report", help="Informe Markdown en esta ruta")
    o = sub.add_parser("oracles", help="Comportamiento contra la especificación (hito 0.5)")
    o.add_argument("--solo", action="append", help="Solo este oráculo o módulo (repetible)")
    o.add_argument("--out", help="Archivo JSON de salida")
    o.add_argument("--report", help="Informe Markdown en esta ruta")
    fz = sub.add_parser("fuzz", help="Fuzzing dirigido: entradas hostiles contra los parsers (hito 0.7)")
    fz.add_argument("--solo", action="append", help="Objetivo concreto (repetible)")
    fz.add_argument("--caso", action="append", help="Caso concreto (repetible)")
    fz.add_argument("--timeout", type=int, default=3, help="Segundos por caso (por defecto 3)")
    fz.add_argument("--report", help="Informe Markdown")
    fz.add_argument("--json", help="Resultado crudo en JSON")
    fz.add_argument("--repro", default="runs", help="Carpeta para los repros de los hallazgos")
    co = sub.add_parser("continuity",
                        help="Continuidad semántica entre transformaciones (hito 0.8)")
    co.add_argument("--frontier", default="B1", choices=["B1"], help="Frontera a medir")
    co.add_argument("--out", help="Archivo JSON de salida")
    co.add_argument("--report", help="Informe Markdown en esta ruta")
    sw = sub.add_parser("sweep", help="Barrido automático: recorre objetivos y guarda lo encontrado")
    sw.add_argument("--todos", action="store_true",
                    help="Todos los módulos de la stdlib, no solo los perfiles")
    sw.add_argument("--solo", action="append", help="Objetivo concreto (repetible)")
    sw.add_argument("--sin-sondas", action="store_true", help="No ejecutar sondas")
    sw.add_argument("--sin-oraculos", action="store_true", help="No ejecutar el banco de oráculos")
    sw.add_argument("--out", default="runs", help="Carpeta de salida (por defecto runs)")
    sw.add_argument("--desde", default="alto", choices=["bajo", "medio", "alto", "critico"],
                    help="Nivel mínimo que guarda (por defecto alto)")
    sw.add_argument("--cada", type=int, default=0, help="Minutos entre vueltas (0 = una sola)")
    sw.add_argument("--vueltas", type=int, default=1, help="Cuántas vueltas (0 = sin fin)")
    sw.add_argument("--progreso", action="store_true", help="Mostrar objetivo por objetivo")
    sw.add_argument("--fuzz", action="store_true",
                    help="Incluir el fuzzing dirigido y por mutación en la vuelta")
    v = sub.add_parser("verify", help="Sondas: confirma o descarta cada candidato (hito 0.4)")
    v.add_argument("target", nargs="?", help="Objetivo (por defecto todos)")
    v.add_argument("--out", help="Archivo JSON de salida")
    v.add_argument("--report", help="Informe Markdown en esta ruta")
    v.add_argument("--compact", action="store_true")
    s = sub.add_parser("serve", help="Inicia la API local y la interfaz web")
    s.add_argument("--host", default=None)
    s.add_argument("--port", type=int, default=None)
    a = p.parse_args(argv)

    if a.cmd == "targets":
        for t in list_profiles():
            print(f"{t['name']:<12} {t['reason']}")
        return 0
    if a.cmd == "explore":
        if a.target not in PROFILES:
            print(f"Objetivo no permitido: {a.target}. Use 'targets'.", file=sys.stderr)
            return 2
        try:
            result = explore_stdlib(a.target)
        except TargetError as ex:
            print(f"Error: {ex}", file=sys.stderr)
            return 1
        text = json.dumps(result, ensure_ascii=False, indent=None if a.compact else 2, sort_keys=False)
        if a.out:
            with open(a.out, "w", encoding="utf-8") as f:
                f.write(text + "\n")
            print(f"{result['stats']['symbols']} símbolos -> {a.out}", file=sys.stderr)
        else:
            print(text)
        return 0
    if a.cmd == "analyze":
        if a.target not in PROFILES:
            print(f"Objetivo no permitido: {a.target}. Use 'targets'.", file=sys.stderr)
            return 2
        from engine.static.analyzer import analyze, render_report
        result = analyze(a.target)
        if a.tainted:
            result["findings"] = [f for f in result["findings"] if f["tainted"]]
            result["stats"]["findings"] = len(result["findings"])
        text = json.dumps(result, ensure_ascii=False, indent=None if a.compact else 2)
        if a.out:
            with open(a.out, "w", encoding="utf-8") as f:
                f.write(text + "\n")
            print(f"{result['stats']['findings']} candidatos -> {a.out}", file=sys.stderr)
        else:
            print(text)
        if a.report:
            with open(a.report, "w", encoding="utf-8") as f:
                f.write(render_report([result]) + "\n")
            print(f"informe -> {a.report}", file=sys.stderr)
        return 0
    if a.cmd == "criticals":
        from engine.static.analyzer import analyze
        por_nivel = {"critico": [], "alto": []}
        for t in PROFILES:
            r = analyze(t)
            alcance = r["stats"]["reach"]["importers"]
            for f in r["findings"]:
                if f["severity"] in por_nivel:
                    por_nivel[f["severity"]].append((t, f, alcance))
        filas, etiqueta = por_nivel["critico"], "críticos"
        if not filas:
            print("0 críticos: ningún fallo confirmado del intérprete.")
            print("El techo del análisis estático es alto; la cima actual es:")
            filas, etiqueta = por_nivel["alto"], "en alto"
        mecanismos = {}
        for t, f, _a in filas:
            mecanismos.setdefault(f["sink"], []).append(f["entry"])
        candidatos = {(t, f["entry"], f["sink"]) for t, f, _a in filas}
        print(f"{len(filas)} filas · {len(candidatos)} candidatos · {len(mecanismos)} mecanismos "
              f"· {len({f['category'] for _t, f, _a in filas})} familias {etiqueta}")
        print("por mecanismo:")
        for sink, entradas in sorted(mecanismos.items(), key=lambda kv: -len(kv[1])):
            muestra = ", ".join(sorted(set(entradas))[:6])
            print(f"  {sink:<18} {len(set(entradas)):>2} entradas  {muestra}")
        print()
        for t, f, _alcance in filas:
            print(f"  {f['score']:<5} {t:<10} {f['entry']:<20} -> {f['sink']:<16} {f['rubric'][:64]}")
        if a.report:
            lineas = ["# PYRAX · candidatos en el techo estático", "",
                      "## La regla", "",
                      "Crítico se reserva para un **fallo confirmado del intérprete**: que haga algo "
                      "incorrecto con una entrada válida. Una API peligrosa alcanzable con datos del "
                      "llamador es la superficie donde un fallo se vuelve grave, no el fallo, así que "
                      "es **alto**. El análisis estático no puede confirmar un fallo y su techo es alto.",
                      "",
                      f"## Hoy: {len(por_nivel['critico'])} críticos", ""]
            if por_nivel["critico"]:
                lineas.append(f"{len(por_nivel['critico'])} candidatos con fallo confirmado.")
            else:
                lineas.append("Ninguno. No hay fallo confirmado del intérprete en los "
                              f"{len(PROFILES)} objetivos.")
            lineas += ["",
                       f"## La cima en alto: {len(filas)} filas, {len(candidatos)} candidatos, "
                       f"{len(mecanismos)} mecanismos, "
                       f"{len({f['category'] for _t, f, _a in filas})} familias", "",
                       "Las filas cuentan entradas: seis alias de la misma llamada son seis filas y "
                       "un mecanismo.", "",
                       "| objetivo | entrada | sink | prioridad | alcance | razón |",
                       "|---|---|---|---|---|---|"]
            for t, f, alcance in filas:
                lineas.append(f"| `{t}` | `{f['entry']}` | `{f['sink']}` | {f['score']} | "
                              f"{alcance} | {f['note'][:90]} |")
            with open(a.report, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lineas) + "\n")
            print(f"informe -> {a.report}", file=sys.stderr)
        return 0
    if a.cmd == "oracles":
        from engine.oracles.banco import render as render_oraculos
        from engine.oracles.banco import run as run_oraculos
        res = run_oraculos(solo=a.solo)
        if a.out:
            with open(a.out, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
        print(f"Python {res['python']} · {len(res['resultados'])} oráculos · "
              f"cumplen {res['resumen']['cumple']} · fallan {res['resumen']['falla']} · "
              f"no aplican {res['resumen']['no aplica']}")
        for x in res["resultados"]:
            marca = "  " if x["veredicto"] == "cumple" else ">>"
            print(f"{marca} {x['id']:<20} {x['veredicto']:<10} {x['observado'][:70]}")
        if a.report:
            with open(a.report, "w", encoding="utf-8") as fh:
                fh.write(render_oraculos(res) + "\n")
            print(f"informe -> {a.report}", file=sys.stderr)
        return 0
    if a.cmd == "continuity":
        from engine.continuity.runner import correr as correr_continuidad
        from engine.continuity.runner import render as render_continuidad
        res = correr_continuidad(frontera=a.frontier)
        r = res["resumen"]
        cal = res["calibracion"]
        print(f"frontera {res['frontera']} · Python {res['python']} · {r['total']} casos · "
              f"cumplen {r['cumple']} · fallan {r['falla']} · no aplican {r['no aplica']} · "
              f"aciertos {r['aciertos']}/{r['total']}")
        print(f"calibración: negativo {'ok' if cal['negativo_ok'] else 'FALLA'} · "
              f"positivo {'ok' if cal['positivo']['ok'] else 'FALLA'} · "
              f"instrumento {'válido' if cal['instrumento_valido'] else 'NO válido'}")
        for h in res["hallazgos"]:
            if h["estatus"] != "cumple":
                print(f"  >> {h['id']:<22} {h['estatus']:<9} {h['observado'][:60]}")
        if a.out:
            with open(a.out, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
        if a.report:
            with open(a.report, "w", encoding="utf-8") as fh:
                fh.write(render_continuidad(res) + "\n")
            print(f"informe -> {a.report}", file=sys.stderr)
        return 0
    if a.cmd == "verify":
        if a.target and a.target not in PROFILES:
            print(f"Objetivo no permitido: {a.target}. Use 'targets'.", file=sys.stderr)
            return 2
        from engine.dynamic.probes import render_verify, verify
        res = verify([a.target] if a.target else None)
        text = json.dumps(res, ensure_ascii=False, indent=None if a.compact else 2)
        if a.out:
            with open(a.out, "w", encoding="utf-8") as f:
                f.write(text + "\n")
            print(f"{res['resumen']['sondas']} sondas -> {a.out}", file=sys.stderr)
        else:
            print(text)
        if a.report:
            with open(a.report, "w", encoding="utf-8") as f:
                f.write(render_verify(res) + "\n")
            print(f"informe -> {a.report}", file=sys.stderr)
        return 0
    if a.cmd == "fuzz":
        import platform as _plat
        from engine.fuzz.corrida import correr, render_fuzz
        c = correr(timeout=a.timeout, solo=a.solo, ids=a.caso, dir_repro=a.repro)
        r = c["resumen"]
        print(f"{r['casos']} casos · {r['hallazgos']} hallazgos · crash {r['crash']} · "
              f"cuelgue {r['cuelgue']} · error interno {r['error_interno']} · "
              f"rechazo {r['rechazo']} · acepta {r['acepta']} · límite {r['limite']}")
        for h in c["hallazgos"]:
            print(f"  {h['severidad']:<8} {h['caso']:<24} {h['veredicto']:<14} "
                  f"{h['senal'] or h['excepcion']:<14} {h['pregunta'][:56]}")
        if a.report:
            with open(a.report, "w", encoding="utf-8") as fh:
                fh.write(render_fuzz(c, _plat.python_version()))
            print(f"informe -> {a.report}", file=sys.stderr)
        if a.json:
            with open(a.json, "w", encoding="utf-8") as fh:
                json.dump(c, fh, ensure_ascii=False, indent=2)
        return 0
    if a.cmd == "sweep":
        from engine.sweep.runner import barrer
        from engine.sweep.runner import objetivos as lista_objetivos
        nombres = lista_objetivos(todos=a.todos, solo=a.solo)
        vueltas = 0
        while a.vueltas == 0 or vueltas < a.vueltas:
            vueltas += 1
            print(f"--- vuelta {vueltas} · {len(nombres)} objetivos · "
                  f"{time.strftime('%Y-%m-%d %H:%M:%S')}", flush=True)
            res = barrer(objetivos=nombres, sondas=not a.sin_sondas,
                         oraculos=not a.sin_oraculos, dir_salida=a.out, desde=a.desde,
                         progreso=(lambda m: print(m, flush=True)) if a.progreso else None,
                         fuzz=a.fuzz)
            r = res["resumen"]
            print(f"críticos {r['criticos']} · altos {r['altos']} ({r['mecanismos_altos']} mecanismos) "
                  f"· nuevos {r['nuevos']} · sondas {r['sondas_confirmadas']} confirmadas/"
                  f"{r['sondas_refutadas']} refutadas · oráculos fallan {r['oraculos_falla']} "
                  f"· fuzz {r.get('fuzz_hallazgos', 0)} · errores {r['con_error']} "
                  f"· {res['duracion_s']} s", flush=True)
            print(f"informe -> {res['carpeta']}/informe.md", flush=True)
            if a.vueltas == 0 or vueltas < a.vueltas:
                print(f"esperando {a.cada} min…", flush=True)
                time.sleep(a.cada * 60)
        return 0
    if a.cmd == "serve":
        from backend.app import serve
        serve(a.host, a.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
