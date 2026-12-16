"""Fronteras de transformación del significado.

Una frontera recibe el fuente de un programa y devuelve la evidencia en bruto: qué se
esperaba, qué se observó y, si hubo, la primera divergencia con su ruta exacta. El runner
responde las otras preguntas (reproducibilidad, estatus, clasificación), así que agregar
B2, B3 o B4 no toca ni el corpus ni el informe.

B1 · fuente -> AST -> `ast.unparse` -> AST. No mide ejecución: mide si la reconstrucción
conserva la estructura. Es la calibración, porque si el instrumento inventa diferencias
acá, cualquier diferencia medida después en B3 sería sospechosa.
"""
import ast

from engine.continuity.arbol import contar, normalizar, primera_divergencia

FRONTERAS = ("B1",)

ESPERADO_B1 = "el AST reconstruido conserva la estructura del original"


def b1_estructura(codigo):
    """¿La reconstrucción conserva el árbol?

    Parsea con `type_comments=True` para que el campo `type_comment` exista: sin eso la
    frontera sería ciega a esa pérdida y daría un `cumple` por no mirar.
    """
    try:
        original = ast.parse(codigo, type_comments=True)
    except SyntaxError as exc:
        return {
            "esperado": "el fuente parsea",
            "observado": f"SyntaxError: {exc.msg} (línea {exc.lineno})",
            "estatus": "no aplica",
            "permitido_por_spec": "indefinido",
            "primera_divergencia": {},
            "evidencia": [],
        }

    try:
        reconstruido_fuente = ast.unparse(original)
        reconstruido = ast.parse(reconstruido_fuente, type_comments=True)
    except Exception as exc:  # una reconstrucción que no parsea es un fallo, no un error nuestro
        return {
            "esperado": ESPERADO_B1,
            "observado": f"la reconstrucción no parsea: {type(exc).__name__}: {exc}",
            "estatus": "falla",
            "permitido_por_spec": "no",
            "primera_divergencia": {"ruta": "modulo", "antes": "AST válido", "despues": "no parseable"},
            "evidencia": [f"ast.unparse devolvió: {reconstruido_fuente[:160]!r}"],
        }

    iguales = normalizar(original) == normalizar(reconstruido)
    divergencia = None if iguales else primera_divergencia(original, reconstruido)
    return {
        "esperado": ESPERADO_B1,
        "observado": ("estructura idéntica" if iguales
                      else f"primera diferencia en {divergencia['ruta']}"),
        "estatus": "cumple" if iguales else "falla",
        "permitido_por_spec": "si" if iguales else "indefinido",
        "primera_divergencia": divergencia or {},
        "evidencia": [
            f"nodos: {contar(original)} originales, {contar(reconstruido)} reconstruidos",
            f"ast.unparse -> {reconstruido_fuente[:160]!r}",
        ],
    }


FRONTERA = {"B1": b1_estructura}
