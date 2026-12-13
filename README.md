# PYRAX · Python Runtime & Analysis eXplorer

Estado: **hito 0.1 · Explorador**. Descubre módulos y símbolos de la biblioteca estándar leyendo el
fuente con `ast` (nunca importa ni ejecuta el código objetivo), emite JSON estable (`schema_version` 0.1),
y lo muestra en una interfaz web. Las fases dinámica, correlación y verificación aparecen como «sin ejecutar».

## Uso
```
python main.py targets
python main.py explore pathlib --out pathlib.json
python main.py serve            # http://127.0.0.1:8000  (PYRAX_HOST / PYRAX_PORT)
python -m unittest discover -s tests -t .
```
Solo biblioteca estándar de Python (≥3.10), sin dependencias; apto para Termux.

## Limitaciones
- Solo definiciones estáticas de módulo/clase; no funciones anidadas, reflexión ni extensiones nativas.
- Los símbolos dentro de `if/try` se marcan condicionales (confianza 0.6).
- Sin relaciones de llamadas (hito 0.2). Se analiza la stdlib del intérprete que ejecuta PYRAX.
- La API escucha en 127.0.0.1 por defecto y no tiene autenticación; no la exponga a redes no confiables.
