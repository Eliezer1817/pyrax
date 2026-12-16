"""Comparación estructural de árboles sintácticos (frontera B1).

La comparación ignora los atributos de ubicación (`lineno`, `col_offset`, `end_lineno`,
`end_col_offset`): son coordenadas del fuente, no significado, y cambian con solo mover
una línea. Todo lo demás cuenta, incluido `type_comment`, porque es una anotación que el
lenguaje guarda en el AST y perderla sí es perder información.
"""
import ast

UBICACION = frozenset({"lineno", "col_offset", "end_lineno", "end_col_offset"})


def normalizar(arbol):
    """Forma canónica del árbol, sin atributos de ubicación."""
    return ast.dump(arbol, annotate_fields=True, include_attributes=False)


def contar(arbol):
    """Cuántos nodos tiene el árbol."""
    return sum(1 for _ in ast.walk(arbol))


def _corto(valor, limite=120):
    texto = repr(valor)
    return texto if len(texto) <= limite else texto[:limite] + "…"


def _mismo_valor(a, b):
    if a == b:
        return True
    return repr(a) == repr(b)  # nan: a != a, pero es el mismo valor


def primera_divergencia(a, b, ruta="modulo"):
    """Ruta y contenido de la primera diferencia estructural entre dos árboles.

    Recorre en orden de fuente (campos del nodo, después elementos de la lista), así que
    la diferencia que devuelve es la que un lector del programa encontraría primero.
    Devuelve `None` si la estructura es idéntica.
    """
    if type(a) is not type(b):
        return {"ruta": ruta, "antes": type(a).__name__, "despues": type(b).__name__}
    if isinstance(a, ast.AST):
        campos_a = dict(ast.iter_fields(a))
        campos_b = dict(ast.iter_fields(b))
        for nombre, valor_a in campos_a.items():
            if nombre in UBICACION:
                continue
            if nombre not in campos_b:
                return {"ruta": f"{ruta}.{nombre}", "antes": _corto(valor_a), "despues": "ausente"}
            hallada = primera_divergencia(valor_a, campos_b[nombre], f"{ruta}.{nombre}")
            if hallada:
                return hallada
        for nombre, valor_b in campos_b.items():
            if nombre not in campos_a and nombre not in UBICACION:
                return {"ruta": f"{ruta}.{nombre}", "antes": "ausente", "despues": _corto(valor_b)}
        return None
    if isinstance(a, list):
        if len(a) != len(b):
            return {"ruta": ruta, "antes": f"{len(a)} elemento(s)", "despues": f"{len(b)} elemento(s)"}
        for i, (x, y) in enumerate(zip(a, b)):
            hallada = primera_divergencia(x, y, f"{ruta}[{i}]")
            if hallada:
                return hallada
        return None
    if not _mismo_valor(a, b):
        return {"ruta": ruta, "antes": _corto(a), "despues": _corto(b)}
    return None
