"""Hito 0.8 · continuidad semántica.

El objeto de estudio deja de ser «¿esta función es peligrosa?» y pasa a ser «¿el
significado que el lenguaje declara se conserva cuando el programa atraviesa sus
transformaciones?».

Cada frontera (fuente -> AST -> reconstrucción -> bytecode -> extensión nativa -> estado
observable) se mide con el mismo instrumento, para que los resultados sean comparables.
B1 calibra el instrumento; B2, B3 y B4 buscan el fenómeno.
"""
