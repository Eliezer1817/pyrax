"""Núcleo del paquete de prueba."""
import os
from typing import List

try:
    import json
except ImportError:
    json = None

LIMIT: int = 10


class Greeter:
    """Saluda a la gente."""

    prefix = "Hola"

    def greet(self, name: str, loud: bool = False) -> str:
        """Devuelve un saludo."""
        return f"{self.prefix} {name}"

    async def greet_later(self, name):
        return self.greet(name)


def add(a, b=1):
    """Suma dos números."""
    return a + b


if os.name == "nt":
    def platform_only():
        pass
