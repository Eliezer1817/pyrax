"""Hito 0.8 · corre la frontera sobre el corpus y arma el registro de evidencia.

Antes del resultado, dos preguntas:

- ¿el instrumento inventa diferencias?   -> control negativo: el corpus declara `cumple`
  y el instrumento tiene que coincidir en todos.
- ¿el detector ve una diferencia real?   -> control positivo: dos árboles que difieren en
  un operador, y el detector tiene que ubicar la primera diferencia, no la última.

Si falla el primero, el número de B1 no significa nada. Si falla el segundo, un `cumple`
sería ceguera del instrumento y no continuidad del significado.
"""
import ast
import platform

from engine.continuity.arbol import primera_divergencia
from engine.continuity.corpus import CORPUS
from engine.continuity.fronteras import FRONTERA
from engine.continuity.modelo import ESTATUS, Hallazgo
from engine.static.analyzer import PYRAX_VERSION

SCHEMA_VERSION = "0.8"

DESCRIPCION = (
    "B1 mide si la reconstrucción conserva el árbol: fuente -> AST -> ast.unparse -> AST, "
    "ignorando las coordenadas del fuente. No mide ejecución: dos AST idénticos no prueban "
    "que el programa haga lo mismo, solo que la reconstrucción no perdió nada."
)

LIMITACIONES = [
    "B1 mide estructura, no ejecución: un `cumple` acá no dice nada sobre el comportamiento.",
    "El corpus es finito y escrito a mano: el veredicto vale para estos casos, no para todo Python.",
    "`ast.unparse` documenta que su salida no tiene por qué coincidir con el fuente; lo que se "
    "compara es el AST, no el texto.",
    "Una divergencia nueva aparece como `permitido_por_spec: indefinido`: hay que leerla a mano "
    "antes de llamarla fallo.",
]


def _control_positivo():
    """Dos programas que difieren en un solo operador: el detector debe ubicarlo."""
    a = ast.parse("x = 1 + 2\ny = 3\n")
    b = ast.parse("x = 1 - 2\ny = 4\n")
    hallada = primera_divergencia(a, b) or {}
    esperada = "modulo.body[0].value.op"
    return {
        "ok": (hallada.get("ruta") == esperada
               and hallada.get("antes") == "Add"
               and hallada.get("despues") == "Sub"),
        "ruta_esperada": esperada,
        "ruta_observada": hallada.get("ruta"),
        "detalle": "dos diferencias a propósito: tiene que reportar la primera, no la última",
    }


def _reproducible(medir, codigo):
    """La misma entrada dos veces: la divergencia tiene que ser la misma."""
    uno = medir(codigo)
    dos = medir(codigo)
    return (uno["estatus"], uno["primera_divergencia"]) == (dos["estatus"], dos["primera_divergencia"])


def correr(casos=None, frontera="B1"):
    """Mide la frontera sobre el corpus y devuelve el registro con su calibración."""
    if frontera not in FRONTERA:
        raise ValueError(f"frontera desconocida: {frontera}. Use {', '.join(FRONTERA)}")
    medir = FRONTERA[frontera]

    hallazgos = []
    for caso in (casos or CORPUS):
        r = medir(caso.codigo)
        estatus = r["estatus"] if r["estatus"] in ESTATUS else "no aplica"
        hallazgos.append(Hallazgo(
            id=caso.id,
            frontera=frontera,
            esperado=r["esperado"],
            observado=r["observado"],
            estatus=estatus,
            permitido_por_spec=r.get("permitido_por_spec", "indefinido"),
            reproducible=_reproducible(medir, caso.codigo),
            evidencia=list(r.get("evidencia", [])),
            primera_divergencia=r.get("primera_divergencia") or {},
            nota=caso.nota,
            declarado=caso.esperado,
            acierta=(estatus == caso.esperado),
        ))

    resumen = {v: sum(1 for h in hallazgos if h.estatus == v) for v in ESTATUS}
    resumen["total"] = len(hallazgos)
    resumen["aciertos"] = sum(1 for h in hallazgos if h.acierta)
    resumen["desaciertos"] = resumen["total"] - resumen["aciertos"]

    negativos = [h for h in hallazgos if h.declarado == "cumple"]
    sin_divergencia = sum(1 for h in negativos if h.estatus == "cumple")
    positivo = _control_positivo()
    negativo_ok = sin_divergencia == len(negativos)

    return {
        "schema_version": SCHEMA_VERSION,
        "pyrax_version": PYRAX_VERSION,
        "python": platform.python_version(),
        "frontera": frontera,
        "descripcion": DESCRIPCION,
        "resumen": resumen,
        "calibracion": {
            "negativo_ok": negativo_ok,
            "negativo_detalle": f"{sin_divergencia}/{len(negativos)} casos sin divergencia",
            "positivo": positivo,
            "instrumento_valido": negativo_ok and positivo["ok"],
        },
        "hallazgos": [h.to_dict() for h in hallazgos],
        "limitations": LIMITACIONES,
    }


def render(result):
    """Informe Markdown de la corrida."""
    r = result["resumen"]
    cal = result["calibracion"]
    pos = cal["positivo"]
    out = [
        f"# PYRAX · continuidad semántica · frontera {result['frontera']} (hito 0.8)", "",
        f"Python {result['python']} · {r['total']} casos · cumplen {r['cumple']} · "
        f"fallan {r['falla']} · no aplican {r['no aplica']} · "
        f"aciertos {r['aciertos']}/{r['total']}", "",
        result["descripcion"], "",
        "## Calibración del instrumento", "",
        "Antes del resultado, dos controles. Sin ellos un «cumple» no distingue entre «el "
        "significado se conservó» y «el detector no miró».", "",
        f"- **control negativo** — {'ok' if cal['negativo_ok'] else 'FALLA'}: "
        f"{cal['negativo_detalle']}. El instrumento no inventa diferencias.",
        f"- **control positivo** — {'ok' if pos['ok'] else 'FALLA'}: dos árboles que difieren "
        f"en un operador; se esperaba `{pos['ruta_esperada']}` y se obtuvo "
        f"`{pos['ruta_observada']}`. {pos['detalle']}.",
        "",
        f"**Instrumento {'válido' if cal['instrumento_valido'] else 'NO válido'}** para medir "
        f"la frontera {result['frontera']}.", "",
        "## Casos", "",
        "| caso | estatus | declarado | reproducible | primera divergencia | qué se esperaba |",
        "|---|---|---|---|---|---|",
    ]
    for h in result["hallazgos"]:
        d = h["primera_divergencia"]
        ruta = f"`{d['ruta']}`" if d else "—"
        out.append(f"| `{h['id']}` | **{h['estatus']}** | {h['declarado']} | "
                   f"{'sí' if h['reproducible'] else 'no'} | {ruta} | {h['esperado']} |")

    fallas = [h for h in result["hallazgos"] if h["estatus"] == "falla"]
    out += ["", "## Divergencias", ""]
    if fallas:
        for h in fallas:
            d = h["primera_divergencia"] or {}
            out += [f"### `{h['id']}`", "",
                    f"- esperado: {h['esperado']}",
                    f"- observado: {h['observado']}",
                    f"- frontera: {h['frontera']}",
                    f"- primera divergencia: `{d.get('ruta', '—')}` "
                    f"({d.get('antes', '—')} -> {d.get('despues', '—')})",
                    f"- permitido por la especificación: **{h['permitido_por_spec']}**",
                    f"- reproducible: {'sí' if h['reproducible'] else 'no'}",
                    f"- por qué el caso está en el corpus: {h['nota']}"]
            for linea in h["evidencia"]:
                out.append(f"- evidencia: {linea}")
            out.append("")
    else:
        out += ["Ninguna: la reconstrucción conservó la estructura en todos los casos.", ""]

    out += ["## Limitaciones", ""]
    out += [f"- {x}" for x in result["limitations"]]
    return "\n".join(out)
