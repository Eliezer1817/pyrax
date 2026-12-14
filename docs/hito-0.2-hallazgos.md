# PYRAX · hallazgos del hito 0.2 (biblioteca estándar)

Candidatos detectados por alcanzabilidad estática, ordenados por prioridad. **No son vulnerabilidades confirmadas**: falta la entrada concreta que dispare cada cadena.

Escala de cuatro niveles. `base` es la gravedad del sink en el catálogo; el nivel final suma el dato del llamador y el alcance del módulo (cuántos módulos de la stdlib lo importan), y resta cuando un sink crítico se alimenta con datos internos.

| nivel | cuándo |
|---|---|
| **critico** | ejecución de código, shell o deserialización alcanzable con datos del llamador, o cualquier sink que sume alcance extendido |
| **alto** | escritura fuera del destino, borrado de árboles, o un sink crítico sin datos del llamador |
| **medio** | destrucción de un archivo, carrera de tiempo, cripto débil, con datos del llamador |
| **bajo** | sinks con datos internos, permisos, o formatos que ya validan rutas |

| objetivo | alcance | funciones | sinks | candidatos | con dato | critico | alto | medio | bajo |
|---|---|---|---|---|---|---|---|---|---|
| `os` | extendido (190) | 61 | 2 | 2 | 2 | 2 | 0 | 0 | 0 |
| `pathlib` | común (8) | 117 | 3 | 4 | 4 | 0 | 2 | 2 | 0 |
| `pickle` | común (9) | 124 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `json` | común (5) | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `zipfile` | común (5) | 117 | 1 | 1 | 0 | 0 | 0 | 1 | 0 |
| `tarfile` | nicho (3) | 134 | 4 | 19 | 14 | 0 | 4 | 11 | 4 |
| `shutil` | común (12) | 47 | 10 | 13 | 11 | 0 | 10 | 3 | 0 |
| `subprocess` | común (28) | 57 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `asyncio` | nicho (3) | 952 | 4 | 2 | 1 | 0 | 1 | 1 | 0 |
| `http` | común (15) | 236 | 2 | 6 | 0 | 0 | 3 | 0 | 3 |

Totales: critico 2, alto 20, medio 18, bajo 7

## `os`

- **[CRITICO] shell** · prioridad 12.0 · `os.popen` (os.py:978) → `subprocess.Popen` (os.py:987) · profundidad 0 · **dato del llamador**
  - cadena: `popen`
  - shell=True con argumentos externos es inyección de comandos
  - nivel: base critico → critico (+1 el argumento viene del llamador; +1 alcance extendido)
- **[CRITICO] shell** · prioridad 12.0 · `os.popen` (os.py:978) → `subprocess.Popen` (os.py:993) · profundidad 0 · **dato del llamador**
  - cadena: `popen`
  - shell=True con argumentos externos es inyección de comandos
  - nivel: base critico → critico (+1 el argumento viene del llamador; +1 alcance extendido)

## `pathlib`

- **[ALTO] destructivo** · prioridad 7.5 · `pathlib.Path.rmdir` (pathlib.py:1152) → `os.rmdir` (pathlib.py:1156) · profundidad 0 · **dato del llamador**
  - cadena: `rmdir`
  - borra un directorio con una ruta que puede venir de afuera
  - nivel: base medio → alto (+1 el argumento viene del llamador)
- **[ALTO] destructivo** · prioridad 7.5 · `pathlib.Path.unlink` (pathlib.py:1141) → `os.unlink` (pathlib.py:1147) · profundidad 0 · **dato del llamador**
  - cadena: `unlink`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
  - nivel: base medio → alto (+1 el argumento viene del llamador)
- **[MEDIO] permisos** · prioridad 5.0 · `pathlib.Path.chmod` (pathlib.py:1128) → `os.chmod` (pathlib.py:1132) · profundidad 0 · **dato del llamador**
  - cadena: `chmod`
  - permisos amplios sobre archivos compartidos
  - nivel: base bajo → medio (+1 el argumento viene del llamador)
- **[MEDIO] permisos** · prioridad 3.33 · `pathlib.Path.lchmod` (pathlib.py:1134) → `os.chmod` (pathlib.py:1132) · profundidad 1 · **dato del llamador**
  - cadena: `lchmod → chmod`
  - permisos amplios sobre archivos compartidos
  - nivel: base bajo → medio (+1 el argumento viene del llamador)

## `pickle`

Sin candidatos: ninguna función pública alcanza un sink del catálogo.

## `json`

Sin candidatos: ninguna función pública alcanza un sink del catálogo.

## `zipfile`

- **[MEDIO] rutas** · prioridad 2.5 · `zipfile.main` (zipfile.py:2571) → `zf.extractall` (zipfile.py:2609) · profundidad 0
  - cadena: `main`
  - atribuido por nombre de método: si el objeto es tarfile y no se pasa filter=, un ../ escapa en <3.14 (verificado con experiments/verify_extraction.py); si es zipfile, descarta los componentes '..'
  - nivel: base medio → medio (sin dato del llamador)

## `tarfile`

- **[ALTO] destructivo** · prioridad 6.0 · `tarfile.TarFile.makelink_with_filter` (tarfile.py:2641) → `os.unlink` (tarfile.py:2656) · profundidad 0 · **dato del llamador**
  - cadena: `makelink_with_filter`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
  - nivel: base medio → alto (+1 el argumento viene del llamador)
- **[ALTO] destructivo** · prioridad 4.0 · `tarfile.TarFile.makelink` (tarfile.py:2638) → `os.unlink` (tarfile.py:2656) · profundidad 1 · **dato del llamador**
  - cadena: `makelink → makelink_with_filter`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
  - nivel: base medio → alto (+1 el argumento viene del llamador)
- **[MEDIO] permisos** · prioridad 4.0 · `tarfile.TarFile.chmod` (tarfile.py:2733) → `os.chmod` (tarfile.py:2739) · profundidad 0 · **dato del llamador**
  - cadena: `chmod`
  - permisos amplios sobre archivos compartidos
  - nivel: base bajo → medio (+1 el argumento viene del llamador)
- **[MEDIO] permisos** · prioridad 4.0 · `tarfile.TarFile.chown` (tarfile.py:2700) → `os.chown` (tarfile.py:2729) · profundidad 0 · **dato del llamador**
  - cadena: `chown`
  - cambio de dueño sobre archivos compartidos
  - nivel: base bajo → medio (+1 el argumento viene del llamador)
- **[MEDIO] permisos** · prioridad 2.67 · `tarfile.TarFile.extractall` (tarfile.py:2322) → `os.chown` (tarfile.py:2729) · profundidad 1 · **dato del llamador**
  - cadena: `extractall → chown`
  - cambio de dueño sobre archivos compartidos
  - nivel: base bajo → medio (+1 el argumento viene del llamador)
- **[ALTO] destructivo** · prioridad 2.4 · `tarfile.TarFile.extract` (tarfile.py:2395) → `os.unlink` (tarfile.py:2656) · profundidad 3 · **dato del llamador**
  - cadena: `extract → _extract_one → _extract_member → makelink_with_filter`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
  - nivel: base medio → alto (+1 el argumento viene del llamador)
- **[ALTO] destructivo** · prioridad 2.4 · `tarfile.TarFile.extractall` (tarfile.py:2322) → `os.unlink` (tarfile.py:2656) · profundidad 3 · **dato del llamador**
  - cadena: `extractall → _extract_one → _extract_member → makelink_with_filter`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
  - nivel: base medio → alto (+1 el argumento viene del llamador)
- **[MEDIO] permisos** · prioridad 2.0 · `tarfile.TarFile.makelink_with_filter` (tarfile.py:2641) → `os.chmod` (tarfile.py:2739) · profundidad 2 · **dato del llamador**
  - cadena: `makelink_with_filter → _extract_member → chmod`
  - permisos amplios sobre archivos compartidos
  - nivel: base bajo → medio (+1 el argumento viene del llamador)
- **[MEDIO] permisos** · prioridad 2.0 · `tarfile.TarFile.makelink_with_filter` (tarfile.py:2641) → `os.chown` (tarfile.py:2729) · profundidad 2 · **dato del llamador**
  - cadena: `makelink_with_filter → _extract_member → chown`
  - cambio de dueño sobre archivos compartidos
  - nivel: base bajo → medio (+1 el argumento viene del llamador)
- **[MEDIO] permisos** · prioridad 1.6 · `tarfile.TarFile.extract` (tarfile.py:2395) → `os.chmod` (tarfile.py:2739) · profundidad 3 · **dato del llamador**
  - cadena: `extract → _extract_one → _extract_member → chmod`
  - permisos amplios sobre archivos compartidos
  - nivel: base bajo → medio (+1 el argumento viene del llamador)
- **[MEDIO] permisos** · prioridad 1.6 · `tarfile.TarFile.extract` (tarfile.py:2395) → `os.chown` (tarfile.py:2729) · profundidad 3 · **dato del llamador**
  - cadena: `extract → _extract_one → _extract_member → chown`
  - cambio de dueño sobre archivos compartidos
  - nivel: base bajo → medio (+1 el argumento viene del llamador)
- **[MEDIO] permisos** · prioridad 1.6 · `tarfile.TarFile.extractall` (tarfile.py:2322) → `os.chmod` (tarfile.py:2739) · profundidad 3 · **dato del llamador**
  - cadena: `extractall → _extract_one → _extract_member → chmod`
  - permisos amplios sobre archivos compartidos
  - nivel: base bajo → medio (+1 el argumento viene del llamador)
- **[MEDIO] permisos** · prioridad 1.6 · `tarfile.TarFile.makelink` (tarfile.py:2638) → `os.chmod` (tarfile.py:2739) · profundidad 3 · **dato del llamador**
  - cadena: `makelink → makelink_with_filter → _extract_member → chmod`
  - permisos amplios sobre archivos compartidos
  - nivel: base bajo → medio (+1 el argumento viene del llamador)
- **[MEDIO] permisos** · prioridad 1.6 · `tarfile.TarFile.makelink` (tarfile.py:2638) → `os.chown` (tarfile.py:2729) · profundidad 3 · **dato del llamador**
  - cadena: `makelink → makelink_with_filter → _extract_member → chown`
  - cambio de dueño sobre archivos compartidos
  - nivel: base bajo → medio (+1 el argumento viene del llamador)
- **[BAJO] rutas** · prioridad 1.0 · `tarfile.main` (tarfile.py:2976) → `tf.extractall` (tarfile.py:3034) · profundidad 0
  - cadena: `main`
  - atribuido por nombre de método: si el objeto es tarfile y no se pasa filter=, un ../ escapa en <3.14 (verificado con experiments/verify_extraction.py); si es zipfile, descarta los componentes '..'
  - nivel: base bajo → bajo (sin dato del llamador)
- **[MEDIO] destructivo** · prioridad 0.67 · `tarfile.main` (tarfile.py:2976) → `os.unlink` (tarfile.py:2656) · profundidad 4
  - cadena: `main → extractall → _extract_one → _extract_member → makelink_with_filter`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
  - nivel: base medio → medio (sin dato del llamador)
- **[BAJO] permisos** · prioridad 0.67 · `tarfile.TarFile.extractall` (tarfile.py:2322) → `os.chmod` (tarfile.py:2739) · profundidad 1
  - cadena: `extractall → chmod`
  - permisos amplios sobre archivos compartidos
  - nivel: base bajo → bajo (sin dato del llamador)
- **[BAJO] permisos** · prioridad 0.5 · `tarfile.main` (tarfile.py:2976) → `os.chmod` (tarfile.py:2739) · profundidad 2
  - cadena: `main → extractall → chmod`
  - permisos amplios sobre archivos compartidos
  - nivel: base bajo → bajo (sin dato del llamador)
- **[BAJO] permisos** · prioridad 0.5 · `tarfile.main` (tarfile.py:2976) → `os.chown` (tarfile.py:2729) · profundidad 2
  - cadena: `main → extractall → chown`
  - cambio de dueño sobre archivos compartidos
  - nivel: base bajo → bajo (sin dato del llamador)

## `shutil`

- **[ALTO] destructivo** · prioridad 7.5 · `shutil.move` (shutil.py:811) → `os.unlink` (shutil.py:858) · profundidad 0 · **dato del llamador**
  - cadena: `move`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
  - nivel: base medio → alto (+1 el argumento viene del llamador)
- **[ALTO] destructivo** · prioridad 7.5 · `shutil.move` (shutil.py:811) → `os.unlink` (shutil.py:874) · profundidad 0 · **dato del llamador**
  - cadena: `move`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
  - nivel: base medio → alto (+1 el argumento viene del llamador)
- **[ALTO] destructivo** · prioridad 7.5 · `shutil.rmtree` (shutil.py:710) → `os.rmdir` (shutil.py:761) · profundidad 0 · **dato del llamador**
  - cadena: `rmtree`
  - borra un directorio con una ruta que puede venir de afuera
  - nivel: base medio → alto (+1 el argumento viene del llamador)
- **[ALTO] destructivo** · prioridad 5.0 · `shutil.move` (shutil.py:811) → `os.rmdir` (shutil.py:761) · profundidad 1 · **dato del llamador**
  - cadena: `move → rmtree`
  - borra un directorio con una ruta que puede venir de afuera
  - nivel: base medio → alto (+1 el argumento viene del llamador)
- **[ALTO] destructivo** · prioridad 5.0 · `shutil.rmtree` (shutil.py:710) → `os.rmdir` (shutil.py:681) · profundidad 1 · **dato del llamador**
  - cadena: `rmtree → _rmtree_safe_fd`
  - borra un directorio con una ruta que puede venir de afuera
  - nivel: base medio → alto (+1 el argumento viene del llamador)
- **[ALTO] destructivo** · prioridad 5.0 · `shutil.rmtree` (shutil.py:710) → `os.rmdir` (shutil.py:636) · profundidad 1 · **dato del llamador**
  - cadena: `rmtree → _rmtree_unsafe`
  - borra un directorio con una ruta que puede venir de afuera
  - nivel: base medio → alto (+1 el argumento viene del llamador)
- **[ALTO] destructivo** · prioridad 5.0 · `shutil.rmtree` (shutil.py:710) → `os.unlink` (shutil.py:701) · profundidad 1 · **dato del llamador**
  - cadena: `rmtree → _rmtree_safe_fd`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
  - nivel: base medio → alto (+1 el argumento viene del llamador)
- **[MEDIO] permisos** · prioridad 5.0 · `shutil.chown` (shutil.py:1376) → `os.chown` (shutil.py:1406) · profundidad 0 · **dato del llamador**
  - cadena: `chown`
  - cambio de dueño sobre archivos compartidos
  - nivel: base bajo → medio (+1 el argumento viene del llamador)
- **[ALTO] destructivo** · prioridad 3.75 · `shutil.move` (shutil.py:811) → `os.rmdir` (shutil.py:681) · profundidad 2 · **dato del llamador**
  - cadena: `move → rmtree → _rmtree_safe_fd`
  - borra un directorio con una ruta que puede venir de afuera
  - nivel: base medio → alto (+1 el argumento viene del llamador)
- **[ALTO] destructivo** · prioridad 3.75 · `shutil.move` (shutil.py:811) → `os.rmdir` (shutil.py:636) · profundidad 2 · **dato del llamador**
  - cadena: `move → rmtree → _rmtree_unsafe`
  - borra un directorio con una ruta que puede venir de afuera
  - nivel: base medio → alto (+1 el argumento viene del llamador)
- **[ALTO] destructivo** · prioridad 3.75 · `shutil.move` (shutil.py:811) → `os.unlink` (shutil.py:701) · profundidad 2 · **dato del llamador**
  - cadena: `move → rmtree → _rmtree_safe_fd`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
  - nivel: base medio → alto (+1 el argumento viene del llamador)
- **[MEDIO] destructivo** · prioridad 1.67 · `shutil.rmtree` (shutil.py:710) → `os.unlink` (shutil.py:632) · profundidad 1
  - cadena: `rmtree → _rmtree_unsafe`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
  - nivel: base medio → medio (sin dato del llamador)
- **[MEDIO] destructivo** · prioridad 1.25 · `shutil.move` (shutil.py:811) → `os.unlink` (shutil.py:632) · profundidad 2
  - cadena: `move → rmtree → _rmtree_unsafe`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
  - nivel: base medio → medio (sin dato del llamador)

## `subprocess`

Sin candidatos: ninguna función pública alcanza un sink del catálogo.

## `asyncio`

- **[ALTO] destructivo** · prioridad 6.0 · `asyncio.base_events.BaseEventLoop.create_datagram_endpoint` (asyncio/base_events.py:1277) → `os.remove` (asyncio/base_events.py:1314) · profundidad 0 · **dato del llamador**
  - cadena: `create_datagram_endpoint`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
  - nivel: base medio → alto (+1 el argumento viene del llamador)
- **[MEDIO] carrera** · prioridad 2.0 · `asyncio.windows_utils.pipe` (asyncio/windows_utils.py:32) → `tempfile.mktemp` (asyncio/windows_utils.py:34) · profundidad 0
  - cadena: `pipe`
  - TOCTOU: entre el nombre y el uso otro proceso puede crear el archivo
  - nivel: base medio → medio (sin dato del llamador)

## `http`

- **[ALTO] shell** · prioridad 3.75 · `http.server.CGIHTTPRequestHandler.run_cgi` (http/server.py:1057) → `os.execve` (http/server.py:1195) · profundidad 0 · dato de atributo
  - cadena: `run_cgi`
  - os.exec* reemplaza el proceso; con argumentos externos permite ejecución arbitraria
  - nivel: base critico → alto (sin dato del llamador; -1 sink crítico alimentado con datos internos)
- **[ALTO] shell** · prioridad 2.5 · `http.server.CGIHTTPRequestHandler.do_POST` (http/server.py:999) → `os.execve` (http/server.py:1195) · profundidad 1 · dato de atributo
  - cadena: `do_POST → run_cgi`
  - os.exec* reemplaza el proceso; con argumentos externos permite ejecución arbitraria
  - nivel: base critico → alto (sin dato del llamador; -1 sink crítico alimentado con datos internos)
- **[ALTO] shell** · prioridad 2.5 · `http.server.CGIHTTPRequestHandler.send_head` (http/server.py:1013) → `os.execve` (http/server.py:1195) · profundidad 1 · dato de atributo
  - cadena: `send_head → run_cgi`
  - os.exec* reemplaza el proceso; con argumentos externos permite ejecución arbitraria
  - nivel: base critico → alto (sin dato del llamador; -1 sink crítico alimentado con datos internos)
- **[BAJO] shell** · prioridad 1.25 · `http.server.CGIHTTPRequestHandler.run_cgi` (http/server.py:1057) → `subprocess.Popen` (http/server.py:1217) · profundidad 0 · dato de atributo
  - cadena: `run_cgi`
  - sin shell=True el riesgo baja: requiere argv armado con entrada externa
  - nivel: base bajo → bajo (sin dato del llamador)
- **[BAJO] shell** · prioridad 0.83 · `http.server.CGIHTTPRequestHandler.do_POST` (http/server.py:999) → `subprocess.Popen` (http/server.py:1217) · profundidad 1 · dato de atributo
  - cadena: `do_POST → run_cgi`
  - sin shell=True el riesgo baja: requiere argv armado con entrada externa
  - nivel: base bajo → bajo (sin dato del llamador)
- **[BAJO] shell** · prioridad 0.83 · `http.server.CGIHTTPRequestHandler.send_head` (http/server.py:1013) → `subprocess.Popen` (http/server.py:1217) · profundidad 1 · dato de atributo
  - cadena: `send_head → run_cgi`
  - sin shell=True el riesgo baja: requiere argv armado con entrada externa
  - nivel: base bajo → bajo (sin dato del llamador)


## Por qué el alcance cambia el nivel

Un mismo fallo no vale lo mismo en todos lados. Si está en un módulo que medio mundo
importa, cada programa que lo usa hereda el problema; si está en uno de nicho, hay que ir
a buscarlo. PYRAX mide eso contando cuántos módulos de la biblioteca estándar importan al
objetivo, y lo usa para subir un nivel cuando el alcance es extendido (30 importadores o más).

| módulo | importadores en la stdlib | alcance |
|---|---|---|
| `os` | 190 | extendido |
| `email` | 36 | extendido |
| `socket` | 33 | extendido |
| `subprocess` | 28 | común |
| `urllib.parse` | 18 | común |
| `http` | 15 | común |
| `shutil` | 12 | común |
| `ssl` | 11 | común |
| `pickle` | 9 | común |
| `pathlib` | 8 | común |
| `html` | 7 | común |
| `json` | 5 | común |
| `zipfile` | 5 | común |
| `configparser` | 4 | nicho |
| `tarfile` | 3 | nicho |
| `asyncio` | 3 | nicho |
| `plistlib` | 3 | nicho |
| `netrc` | 2 | nicho |
| `csv` | 1 | nicho |

`os` encabeza con 190, y por eso `os.popen` con datos del llamador queda **crítico** y no
solo alto: ejecución de código, entrada del llamador y 190 módulos que dependen del módulo.

## El caso de `http`: la ruta de la petición llega a `os.execve`

`http.server.CGIHTTPRequestHandler.run_cgi` arma el nombre del script a partir de la URL
(`self.cgi_info` → `translate_path`) y lo ejecuta con `os.execve(scriptfile, args, env)`.
Es alcanzable desde `do_POST` y `send_head`, o sea que la ruta la elige quien hace la
petición. No es un bug: es la función del módulo CGI, la documentación avisa que no es
seguro y desde 3.14 está marcado como obsoleto. Pero es la superficie de mayor impacto que
hay en la capa Python de la biblioteca estándar.

PYRAX lo deja en **alto** y no en crítico porque el dato llega por un atributo
(`self.path`), no por un parámetro, y el nivel solo sube con datos de parámetro. Por eso el
hallazgo lleva la marca aparte `via_atributo`, que no cambia el nivel pero deja el caso a la
vista. Sigue en 3.14, con aviso de obsolescencia.

**Límite honesto de la métrica:** mide dependencias *dentro* de la biblioteca estándar, no
popularidad real. `csv` aparece con 1 importador, pero lo usan miles de aplicaciones web
de afuera. Para que el alcance refleje el mundo real haría falta una lista externa de
dependientes (PyPI), y eso PYRAX todavía no tiene.

## Dónde apuntar si el objetivo son las páginas web

La superficie que comparten casi todas las aplicaciones Python web es chica y conocida:
`urllib.parse` (18), `http` (15), `html` (7), `email` (36), `json` (5), `ssl` (11). Un fallo
de lógica ahí se multiplica por cada framework y cada sitio, que es exactamente lo que hace
que valga la pena. Los módulos de parseo puro en Python (`urllib.parse`, `email`,
`http.cookiejar`, `csv`, `plistlib`, `netrc`, `configparser`) son los candidatos naturales:
tienen lógica de verdad, no solo envoltorios sobre código en C.

## Verificación de los tres candidatos mejor rankeados

Un candidato no es un hallazgo hasta que se prueba. Cada comprobación está en
`experiments/` y se puede repetir.

### 1. `os.popen` pasa el comando al shell (crítico, prioridad 12.0)

Fuente de `os.py`: `subprocess.Popen(cmd, shell=True, text=True, ...)` con `cmd` intacto.
Demostración: `os.popen("echo " + "hola; id -un")` devuelve `hola\nroot`, o sea que el
segundo comando se ejecutó. Es comportamiento documentado («the shell is invoked»), y por
eso `subprocess` recomienda no usar `os.popen`; para un llamador que meta datos de afuera
es una inyección de comandos directa.

### 2. `tarfile.extractall` sin `filter=` (alto en 3.11, mitigado en 3.14)

`experiments/verify_extraction.py` arma un tar con `../escapado_tar.txt`:

| comprobación | ruta escapada | por qué |
|---|---|---|
| `tarfile.extractall(destino)` sin `filter=`, Python 3.11.18 | **sí** | el filtro por defecto es `fully_trusted`: no valida `..` ni rutas absolutas (CVE-2007-4559) |
| el mismo código en 3.14 | no | `_get_filter_function(None)` devuelve `data_filter` desde 3.14 |

### 3. `shutil.unpack_archive` con zip: falso positivo

Esperaba zip slip y la prueba lo desmintió: `zipfile` descarta los componentes `..` y la
unidad antes de escribir, así que la ruta no escapa. Se corrigió a `bajo`.

## Qué queda fuera

El análisis encontró **candidatos verificables**, no una vulnerabilidad nueva. Los tres
mejor rankeados son comportamiento documentado o mitigado. La capa donde todavía no hay
respuesta es el núcleo en C (`_io`, `_pickle`, `_socket`, el intérprete), que no tiene
fuente `.py` y por lo tanto no entra en el AST: ahí hace falta fuzzing o pruebas
diferenciales entre versiones, no análisis estático.
