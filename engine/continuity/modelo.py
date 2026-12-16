"""Hito 0.8 · el registro de evidencia.

Una diferencia entre dos ejecuciones no es un hallazgo. Para que signifique algo, el
registro tiene que responder seis preguntas, en este orden:

1. ¿qué se esperaba?              -> `esperado`
2. ¿qué sucedió realmente?        -> `observado`
3. ¿en qué frontera apareció
   la primera divergencia?        -> `frontera` + `primera_divergencia`
4. ¿lo permite la especificación? -> `permitido_por_spec`
5. ¿es reproducible?              -> `reproducible`
6. ¿qué evidencia la clasifica?   -> `evidencia`

Sin las seis, PYRAX sería un detector de diferencias: diría que dos cosas no coinciden y
no podría decir qué significa. `no aplica` cubre lo que la frontera no llegó a medir.
"""
from dataclasses import asdict, dataclass, field

ESTATUS = ("cumple", "falla", "no aplica")
PERMITIDO = ("si", "no", "indefinido")


@dataclass
class Caso:
    """Un programa del corpus y el veredicto que quien lo escribe declara para él."""

    id: str
    codigo: str
    esperado: str   # cumple | falla, declarado antes de medir
    nota: str = ""


@dataclass
class Hallazgo:
    """Lo que el instrumento observó en un caso, con las seis respuestas."""

    id: str
    frontera: str
    esperado: str
    observado: str
    estatus: str
    permitido_por_spec: str
    reproducible: bool
    evidencia: list = field(default_factory=list)
    primera_divergencia: dict = field(default_factory=dict)
    nota: str = ""
    declarado: str = ""
    acierta: bool = False

    def to_dict(self):
        return asdict(self)
