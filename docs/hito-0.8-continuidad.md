# PYRAX · continuidad semántica · frontera B1 (hito 0.8)

Python 3.12.3 · 31 casos · cumplen 31 · fallan 0 · no aplican 0 · aciertos 31/31

B1 mide si la reconstrucción conserva el árbol: fuente -> AST -> ast.unparse -> AST, ignorando las coordenadas del fuente. No mide ejecución: dos AST idénticos no prueban que el programa haga lo mismo, solo que la reconstrucción no perdió nada.

## Calibración del instrumento

Antes del resultado, dos controles. Sin ellos un «cumple» no distingue entre «el significado se conservó» y «el detector no miró».

- **control negativo** — ok: 31/31 casos sin divergencia. El instrumento no inventa diferencias.
- **control positivo** — ok: dos árboles que difieren en un operador; se esperaba `modulo.body[0].value.op` y se obtuvo `modulo.body[0].value.op`. dos diferencias a propósito: tiene que reportar la primera, no la última.

**Instrumento válido** para medir la frontera B1.

## Casos

| caso | estatus | declarado | reproducible | primera divergencia | qué se esperaba |
|---|---|---|---|---|---|
| `aritmetica` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `comparacion-encadenada` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `comprension` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `generador` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `lambda-yield` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `fstring-debug` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `fstring-anidada` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `fstring-comillas` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `match` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `except-star` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `async-comp` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `decorador` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `clase-docstring` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `pep695-generic` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `pep695-type` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `pep695-class` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `with-parent` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `star-subscript` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `annassign` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `slice-tuple` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `yield-from` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `raise-from` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `global` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `bytes-nul` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `raw-string` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `num-octal` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `unicode-ident` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `type-ignore` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `concatenada` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `del-sub` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |
| `assert-msg` | **cumple** | cumple | sí | — | el AST reconstruido conserva la estructura del original |

## Divergencias

Ninguna: la reconstrucción conservó la estructura en todos los casos.

## Limitaciones

- B1 mide estructura, no ejecución: un `cumple` acá no dice nada sobre el comportamiento.
- El corpus es finito y escrito a mano: el veredicto vale para estos casos, no para todo Python.
- `ast.unparse` documenta que su salida no tiene por qué coincidir con el fuente; lo que se compara es el AST, no el texto.
- Una divergencia nueva aparece como `permitido_por_spec: indefinido`: hay que leerla a mano antes de llamarla fallo.
