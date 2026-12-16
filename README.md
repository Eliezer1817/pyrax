# PYRAX · Python Runtime & Analysis eXplorer

Estado: **hitos 0.1 (explorador), 0.2 (análisis estático) y 0.3 (ejecución)**. Descubre módulos y símbolos de la biblioteca
estándar leyendo el fuente con `ast` (nunca importa el objetivo en el proceso del servidor), emite JSON
estable (`schema_version` 0.1), y ejecuta código del usuario en un subproceso aislado capturando la traza
de llamadas, excepciones, stdout y resultado (`schema_version` 0.3). La correlación (0.4) y la verificación aparecen como «sin ejecutar».

![Panel de métricas](docs/panel-metricas.png)

Cada vista tiene enlace propio (`#metricas`, `#oraculos`, `#dinamica`): el hash manda y los
clics lo actualizan. La verificación se pinta aparte del resto del panel, con control de
respuestas viejas al cambiar de pestaña, filtro por objetivo y botón de recálculo.

La pestaña **Análisis estático** es el panel de métricas: volumen analizado (objetivos,
módulos, funciones, aristas, sinks), distribución por nivel en cuatro escalones, candidatos
y alcance por objetivo, categorías de riesgo y los hallazgos mejor rankeados con su cadena
completa. Todo sale de `GET /api/overview`, que agrega los objetivos permitidos.

El barrido (hito 0.6) es el que trabaja sin que lo mires: recorre los 21 perfiles o los 221
módulos de la stdlib, corre sondas y oráculos, y deja `runs/<fecha>/informe.md` con lo de esa
vuelta y `runs/hallazgos.jsonl` con un registro que no repite lo ya visto. Guarda desde alto
hacia arriba, porque crítico exige un fallo confirmado. Detalle en `docs/hito-0.6-barrido.md`.

El banco de oráculos (hito 0.5) ataca el punto ciego que el análisis estático no puede ver: el
parseo equivocado. No busca sinks, compara el intérprete contra la especificación con tres
familias de prueba: casos con resultado conocido (el esquema oculto tras caracteres de control,
el `;` en la consulta, el CRLF en la cabecera), propiedades de ida y vuelta (URL, HTML, CSV,
shlex, plist, JSON) y comportamiento por versión (`tarfile.data_filter`). Un `falla` es una
discrepancia para leer, no todavía una vulnerabilidad.

La verificación (hito 0.4) da el paso que faltaba: cada sonda arma la entrada hostil,
ejecuta el candidato en un directorio temporal y observa una señal concreta. El veredicto es
**confirmado** o **refutado**, con la evidencia escrita y el impacto declarado
(`vulnerabilidad`, `comportamiento documentado` o `depende del llamador`), porque confirmar
el mecanismo no es lo mismo que tener un fallo. Las categorías sin sonda quedan listadas
como no concluyentes, no como limpias.

El análisis estático (hito 0.2) arma el grafo de llamadas del módulo y calcula qué
funciones públicas alcanzan un sink peligroso (eval, shell, deserialización, extracción de
archivos, permisos, cripto débil), con la cadena completa y su línea. Cada candidato lleva `tainted`: el argumento del sink
se deriva de un parámetro de la entrada pública, o sea que lo controla el llamador. La
prioridad combina severidad, esa marca, el alcance del módulo y la distancia al sink, y `--tainted` filtra solo
los que reciben datos de afuera. También mira la **API pública como sink**: `pickle.loads`
no llama a nada peligroso, es peligroso cuando el llamador le pasa datos, así que sin esa
regla el RCE canónico de deserialización no aparecía. Y cuando el nombre público es un alias
a una extensión en C (`loads` → `_pickle.loads`), reporta el camino en Python puro y lo dice,
en vez de devolver cero. El nivel final sale de cuatro escalones (crítico, alto,
medio, bajo): el catálogo fija la base y después suma el dato del llamador y el alcance
(cuántos módulos de la stdlib importan al objetivo), o resta cuando un sink crítico se
alimenta con datos internos.

**Crítico se reserva para un fallo confirmado del intérprete**: que haga algo incorrecto con
una entrada válida. Una API peligrosa alcanzable con datos del llamador es la superficie donde
un fallo se vuelve grave, no el fallo, así que su techo es **alto**. El análisis estático no
puede confirmar un fallo, de modo que hoy no emite ningún crítico, y el informe lo dice en vez
de inflar la cuenta. Son **candidatos**:
la confirmación exige una entrada concreta, y `experiments/verify_extraction.py` muestra
cómo se pasa de candidato a hecho verificado.

La continuidad semántica (hito 0.8) cambia el objeto de estudio: en vez de preguntar si una
función es peligrosa, pregunta si el significado que el lenguaje declara sobrevive a sus
transformaciones. La frontera **B1** (fuente → AST → `ast.unparse` → AST) es la calibración
del instrumento: 31 casos, ninguno pierde estructura en CPython 3.12. Antes del resultado se
comprueban dos controles —que el detector no inventa diferencias ni es ciego—, porque sin
ellos un «cumple» no distingue entre continuidad del significado y ceguera del instrumento.
B2, B3 y B4 usan el mismo registro de seis respuestas (esperado, observado, frontera,
permitido por la especificación, reproducible, evidencia). Detalle en
`docs/hito-0.8-continuidad.md`.

## Uso
```
python main.py targets
python main.py explore pathlib --out pathlib.json
python main.py analyze tarfile --out tarfile.json --report tarfile.md   # hito 0.2
python main.py continuity --report docs/hito-0.8-continuidad.md        # hito 0.8
python main.py serve            # http://127.0.0.1:8000  (PYRAX_HOST / PYRAX_PORT)
python -m unittest discover -s tests -t .
```

En la interfaz, pestaña **Traza dinámica** (o menú *Análisis Dinámico*): elige un ejemplo o escribe una
expresión, pulsa **▶ Ejecutar** y revisa resultado, stdout, excepción y eventos en el Monitor de Ejecución.

Ejecución aislada: subproceso `python -I -B`, directorio temporal como cwd, entorno vacío, límites
`RLIMIT_CPU/AS/FSIZE` y tiempo de pared (5 s por defecto, máx. 15 s). **Es contención, no un sandbox de
seguridad**: el código ejecutado tiene los mismos permisos que el usuario que lanza PYRAX. Ejecuta solo
código propio.
Solo biblioteca estándar de Python (≥3.10), sin dependencias; apto para Termux.

## Limitaciones
- Solo definiciones estáticas de módulo/clase; no funciones anidadas, reflexión ni extensiones nativas.
- Los símbolos dentro de `if/try` se marcan condicionales (confianza 0.6).
- Sin relaciones de llamadas estáticas (hito 0.2). Se analiza la stdlib del intérprete que ejecuta PYRAX.
- La traza dinámica solo cubre marcos del código del usuario y del módulo objetivo (no las librerías que importa).
- No hay aislamiento de red: el código ejecutado puede abrir conexiones si el entorno lo permite.
- La API escucha en 127.0.0.1 por defecto y no tiene autenticación; no la exponga a redes no confiables.
- `/api/run` rechaza (403) las peticiones con `Origin` de otro sitio y (415) las que no envían
  `Content-Type: application/json`, para que una web abierta no pueda ejecutar código local.
