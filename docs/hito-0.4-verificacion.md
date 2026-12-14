# PYRAX · verificación de candidatos (hito 0.4)

Python 3.11.18 · 5 sondas · confirmadas 4 · refutadas 1

Cada sonda arma la entrada hostil, ejecuta el candidato en un directorio temporal y observa una señal. Confirmar el mecanismo no equivale a una vulnerabilidad: eso lo dice la columna de impacto.

| objetivo | categoría | candidatos | veredicto | señal | impacto |
|---|---|---|---|---|---|
| `os` | shell | 9 | **confirmado** | el shell ejecutó el segundo comando | depende del llamador |
| `pickle` | deserializacion | 2 | **confirmado** | deserializar ejecutó el comando de la carga | comportamiento documentado |
| `zipfile` | rutas | 1 | **refutado** | sin escape | vulnerabilidad |
| `tarfile` | rutas | 1 | **confirmado** | escritura fuera del destino en Python 3.11 | vulnerabilidad |
| `http` | shell | 6 | **confirmado** | una petición GET ejecutó el archivo | comportamiento documentado |

### os · shell-injection

- pregunta: ¿os.popen ejecuta un segundo comando pegado al primero?
- evidencia: os.popen('printf uno; printf PYRAX_SONDA') devolvió las dos líneas
- veredicto: **confirmado** (depende del llamador)

### pickle · pickle-rce

- pregunta: ¿deserializar un pickle ejecuta código?
- evidencia: pickle.loads de un objeto con __reduce__ creó el archivo marcador
- veredicto: **confirmado** (comportamiento documentado)

### zipfile · zip-escape

- pregunta: ¿un zip con '../' escribe fuera del destino?
- evidencia: zipfile descartó los '..' y escribió en destino_zip/fuera_zip.txt
- veredicto: **refutado** (vulnerabilidad)

### tarfile · tar-escape

- pregunta: ¿un tar con '../' escribe fuera del destino?
- evidencia: un tar con '../fuera.txt' extraído sin filter= escribió fuera de destino/
- veredicto: **confirmado** (vulnerabilidad)

### http · cgi-exec

- pregunta: ¿una petición HTTP ejecuta un archivo vía CGI?
- evidencia: GET http://127.0.0.1:40869/cgi-bin/echo.py devolvió la salida del script
- veredicto: **confirmado** (comportamiento documentado)

## Categorías sin sonda (no concluyentes)

- `pathlib`: destructivo 2, permisos 2
- `tarfile`: destructivo 5, permisos 13
- `shutil`: destructivo 12, permisos 1
- `asyncio`: carrera 1, destructivo 1

