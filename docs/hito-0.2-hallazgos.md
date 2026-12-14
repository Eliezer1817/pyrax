# PYRAX · hallazgos del hito 0.2 (biblioteca estándar)

Candidatos detectados por alcanzabilidad estática, ordenados por prioridad. **No son vulnerabilidades confirmadas**: falta la entrada concreta que dispare cada cadena.

`dato` = el argumento del sink se deriva de un parámetro de la entrada pública, así que el llamador lo controla. Sin esa marca, el sink se llama con datos internos.

| objetivo | funciones | aristas | sinks | candidatos | con dato del llamador |
|---|---|---|---|---|---|
| `os` | 61 | 24 | 2 | 2 | 2 |
| `pathlib` | 117 | 103 | 3 | 4 | 4 |
| `pickle` | 124 | 235 | 2 | 0 | 0 |
| `json` | 23 | 7 | 0 | 0 | 0 |
| `zipfile` | 117 | 104 | 1 | 1 | 0 |
| `tarfile` | 134 | 274 | 4 | 19 | 14 |
| `shutil` | 47 | 42 | 10 | 13 | 11 |
| `subprocess` | 57 | 83 | 0 | 0 | 0 |
| `asyncio` | 952 | 678 | 4 | 2 | 1 |

Totales por severidad: alta 2, baja 17, media 22

## `os`

- **[alta] shell** · prioridad 6.0 · `os.popen` (os.py:978) → `subprocess.Popen` (os.py:987) · profundidad 0 · **dato del llamador**
  - cadena: `popen`
  - shell=True con argumentos externos es inyección de comandos
- **[alta] shell** · prioridad 6.0 · `os.popen` (os.py:978) → `subprocess.Popen` (os.py:993) · profundidad 0 · **dato del llamador**
  - cadena: `popen`
  - shell=True con argumentos externos es inyección de comandos

## `pathlib`

- **[media] destructivo** · prioridad 4.0 · `pathlib.Path.rmdir` (pathlib.py:1152) → `os.rmdir` (pathlib.py:1156) · profundidad 0 · **dato del llamador**
  - cadena: `rmdir`
  - borra un directorio con una ruta que puede venir de afuera
- **[media] destructivo** · prioridad 4.0 · `pathlib.Path.unlink` (pathlib.py:1141) → `os.unlink` (pathlib.py:1147) · profundidad 0 · **dato del llamador**
  - cadena: `unlink`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
- **[baja] permisos** · prioridad 2.0 · `pathlib.Path.chmod` (pathlib.py:1128) → `os.chmod` (pathlib.py:1132) · profundidad 0 · **dato del llamador**
  - cadena: `chmod`
  - permisos amplios sobre archivos compartidos
- **[baja] permisos** · prioridad 1.33 · `pathlib.Path.lchmod` (pathlib.py:1134) → `os.chmod` (pathlib.py:1132) · profundidad 1 · **dato del llamador**
  - cadena: `lchmod → chmod`
  - permisos amplios sobre archivos compartidos

## `pickle`

Sin candidatos: ninguna función pública alcanza un sink del catálogo.

## `json`

Sin candidatos: ninguna función pública alcanza un sink del catálogo.

## `zipfile`

- **[media] rutas** · prioridad 2.0 · `zipfile.main` (zipfile.py:2571) → `zf.extractall` (zipfile.py:2609) · profundidad 0
  - cadena: `main`
  - atribuido por nombre de método: si el objeto es tarfile y no se pasa filter=, un ../ escapa en <3.14 (verificado con experiments/verify_extraction.py); si es zipfile, descarta los componentes '..'

## `tarfile`

- **[media] destructivo** · prioridad 4.0 · `tarfile.TarFile.makelink_with_filter` (tarfile.py:2641) → `os.unlink` (tarfile.py:2656) · profundidad 0 · **dato del llamador**
  - cadena: `makelink_with_filter`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
- **[media] destructivo** · prioridad 2.67 · `tarfile.TarFile.makelink` (tarfile.py:2638) → `os.unlink` (tarfile.py:2656) · profundidad 1 · **dato del llamador**
  - cadena: `makelink → makelink_with_filter`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
- **[baja] permisos** · prioridad 2.0 · `tarfile.TarFile.chmod` (tarfile.py:2733) → `os.chmod` (tarfile.py:2739) · profundidad 0 · **dato del llamador**
  - cadena: `chmod`
  - permisos amplios sobre archivos compartidos
- **[baja] permisos** · prioridad 2.0 · `tarfile.TarFile.chown` (tarfile.py:2700) → `os.chown` (tarfile.py:2729) · profundidad 0 · **dato del llamador**
  - cadena: `chown`
  - cambio de dueño sobre archivos compartidos
- **[media] destructivo** · prioridad 1.6 · `tarfile.TarFile.extract` (tarfile.py:2395) → `os.unlink` (tarfile.py:2656) · profundidad 3 · **dato del llamador**
  - cadena: `extract → _extract_one → _extract_member → makelink_with_filter`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
- **[media] destructivo** · prioridad 1.6 · `tarfile.TarFile.extractall` (tarfile.py:2322) → `os.unlink` (tarfile.py:2656) · profundidad 3 · **dato del llamador**
  - cadena: `extractall → _extract_one → _extract_member → makelink_with_filter`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
- **[baja] permisos** · prioridad 1.33 · `tarfile.TarFile.extractall` (tarfile.py:2322) → `os.chown` (tarfile.py:2729) · profundidad 1 · **dato del llamador**
  - cadena: `extractall → chown`
  - cambio de dueño sobre archivos compartidos
- **[baja] rutas** · prioridad 1.0 · `tarfile.main` (tarfile.py:2976) → `tf.extractall` (tarfile.py:3034) · profundidad 0
  - cadena: `main`
  - atribuido por nombre de método: si el objeto es tarfile y no se pasa filter=, un ../ escapa en <3.14 (verificado con experiments/verify_extraction.py); si es zipfile, descarta los componentes '..'
- **[baja] permisos** · prioridad 1.0 · `tarfile.TarFile.makelink_with_filter` (tarfile.py:2641) → `os.chmod` (tarfile.py:2739) · profundidad 2 · **dato del llamador**
  - cadena: `makelink_with_filter → _extract_member → chmod`
  - permisos amplios sobre archivos compartidos
- **[baja] permisos** · prioridad 1.0 · `tarfile.TarFile.makelink_with_filter` (tarfile.py:2641) → `os.chown` (tarfile.py:2729) · profundidad 2 · **dato del llamador**
  - cadena: `makelink_with_filter → _extract_member → chown`
  - cambio de dueño sobre archivos compartidos
- **[baja] permisos** · prioridad 0.8 · `tarfile.TarFile.extract` (tarfile.py:2395) → `os.chmod` (tarfile.py:2739) · profundidad 3 · **dato del llamador**
  - cadena: `extract → _extract_one → _extract_member → chmod`
  - permisos amplios sobre archivos compartidos
- **[baja] permisos** · prioridad 0.8 · `tarfile.TarFile.extract` (tarfile.py:2395) → `os.chown` (tarfile.py:2729) · profundidad 3 · **dato del llamador**
  - cadena: `extract → _extract_one → _extract_member → chown`
  - cambio de dueño sobre archivos compartidos
- **[baja] permisos** · prioridad 0.8 · `tarfile.TarFile.extractall` (tarfile.py:2322) → `os.chmod` (tarfile.py:2739) · profundidad 3 · **dato del llamador**
  - cadena: `extractall → _extract_one → _extract_member → chmod`
  - permisos amplios sobre archivos compartidos
- **[baja] permisos** · prioridad 0.8 · `tarfile.TarFile.makelink` (tarfile.py:2638) → `os.chmod` (tarfile.py:2739) · profundidad 3 · **dato del llamador**
  - cadena: `makelink → makelink_with_filter → _extract_member → chmod`
  - permisos amplios sobre archivos compartidos
- **[baja] permisos** · prioridad 0.8 · `tarfile.TarFile.makelink` (tarfile.py:2638) → `os.chown` (tarfile.py:2729) · profundidad 3 · **dato del llamador**
  - cadena: `makelink → makelink_with_filter → _extract_member → chown`
  - cambio de dueño sobre archivos compartidos
- **[media] destructivo** · prioridad 0.67 · `tarfile.main` (tarfile.py:2976) → `os.unlink` (tarfile.py:2656) · profundidad 4
  - cadena: `main → extractall → _extract_one → _extract_member → makelink_with_filter`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
- **[baja] permisos** · prioridad 0.67 · `tarfile.TarFile.extractall` (tarfile.py:2322) → `os.chmod` (tarfile.py:2739) · profundidad 1
  - cadena: `extractall → chmod`
  - permisos amplios sobre archivos compartidos
- **[baja] permisos** · prioridad 0.5 · `tarfile.main` (tarfile.py:2976) → `os.chmod` (tarfile.py:2739) · profundidad 2
  - cadena: `main → extractall → chmod`
  - permisos amplios sobre archivos compartidos
- **[baja] permisos** · prioridad 0.5 · `tarfile.main` (tarfile.py:2976) → `os.chown` (tarfile.py:2729) · profundidad 2
  - cadena: `main → extractall → chown`
  - cambio de dueño sobre archivos compartidos

## `shutil`

- **[media] destructivo** · prioridad 4.0 · `shutil.move` (shutil.py:811) → `os.unlink` (shutil.py:858) · profundidad 0 · **dato del llamador**
  - cadena: `move`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
- **[media] destructivo** · prioridad 4.0 · `shutil.move` (shutil.py:811) → `os.unlink` (shutil.py:874) · profundidad 0 · **dato del llamador**
  - cadena: `move`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
- **[media] destructivo** · prioridad 4.0 · `shutil.rmtree` (shutil.py:710) → `os.rmdir` (shutil.py:761) · profundidad 0 · **dato del llamador**
  - cadena: `rmtree`
  - borra un directorio con una ruta que puede venir de afuera
- **[media] destructivo** · prioridad 2.67 · `shutil.move` (shutil.py:811) → `os.rmdir` (shutil.py:761) · profundidad 1 · **dato del llamador**
  - cadena: `move → rmtree`
  - borra un directorio con una ruta que puede venir de afuera
- **[media] destructivo** · prioridad 2.67 · `shutil.rmtree` (shutil.py:710) → `os.rmdir` (shutil.py:681) · profundidad 1 · **dato del llamador**
  - cadena: `rmtree → _rmtree_safe_fd`
  - borra un directorio con una ruta que puede venir de afuera
- **[media] destructivo** · prioridad 2.67 · `shutil.rmtree` (shutil.py:710) → `os.rmdir` (shutil.py:636) · profundidad 1 · **dato del llamador**
  - cadena: `rmtree → _rmtree_unsafe`
  - borra un directorio con una ruta que puede venir de afuera
- **[media] destructivo** · prioridad 2.67 · `shutil.rmtree` (shutil.py:710) → `os.unlink` (shutil.py:701) · profundidad 1 · **dato del llamador**
  - cadena: `rmtree → _rmtree_safe_fd`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
- **[media] destructivo** · prioridad 2.0 · `shutil.move` (shutil.py:811) → `os.rmdir` (shutil.py:681) · profundidad 2 · **dato del llamador**
  - cadena: `move → rmtree → _rmtree_safe_fd`
  - borra un directorio con una ruta que puede venir de afuera
- **[media] destructivo** · prioridad 2.0 · `shutil.move` (shutil.py:811) → `os.rmdir` (shutil.py:636) · profundidad 2 · **dato del llamador**
  - cadena: `move → rmtree → _rmtree_unsafe`
  - borra un directorio con una ruta que puede venir de afuera
- **[media] destructivo** · prioridad 2.0 · `shutil.move` (shutil.py:811) → `os.unlink` (shutil.py:701) · profundidad 2 · **dato del llamador**
  - cadena: `move → rmtree → _rmtree_safe_fd`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
- **[baja] permisos** · prioridad 2.0 · `shutil.chown` (shutil.py:1376) → `os.chown` (shutil.py:1406) · profundidad 0 · **dato del llamador**
  - cadena: `chown`
  - cambio de dueño sobre archivos compartidos
- **[media] destructivo** · prioridad 1.33 · `shutil.rmtree` (shutil.py:710) → `os.unlink` (shutil.py:632) · profundidad 1
  - cadena: `rmtree → _rmtree_unsafe`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
- **[media] destructivo** · prioridad 1.0 · `shutil.move` (shutil.py:811) → `os.unlink` (shutil.py:632) · profundidad 2
  - cadena: `move → rmtree → _rmtree_unsafe`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo

## `subprocess`

Sin candidatos: ninguna función pública alcanza un sink del catálogo.

## `asyncio`

- **[media] destructivo** · prioridad 4.0 · `asyncio.base_events.BaseEventLoop.create_datagram_endpoint` (asyncio/base_events.py:1277) → `os.remove` (asyncio/base_events.py:1314) · profundidad 0 · **dato del llamador**
  - cadena: `create_datagram_endpoint`
  - borra un archivo: con una ruta de afuera destruye datos ajenos al módulo
- **[media] carrera** · prioridad 2.0 · `asyncio.windows_utils.pipe` (asyncio/windows_utils.py:32) → `tempfile.mktemp` (asyncio/windows_utils.py:34) · profundidad 0
  - cadena: `pipe`
  - TOCTOU: entre el nombre y el uso otro proceso puede crear el archivo


## Verificación de los tres candidatos mejor rankeados

Un candidato no es un hallazgo hasta que se prueba. Cada comprobación está en
`experiments/` y se puede repetir.

### 1. `os.popen` pasa el comando al shell (prioridad 6.0, dato del llamador)

Fuente de `os.py`: `subprocess.Popen(cmd, shell=True, text=True, ...)` con `cmd` intacto.
Demostración: `os.popen("echo " + "hola; id -un")` devuelve `hola\nroot`, o sea que el
segundo comando se ejecutó. Es comportamiento documentado («the shell is invoked»), y por
eso `subprocess` recomienda no usar `os.popen`; para un llamador que meta datos de afuera
es una inyección de comandos directa.

### 2. `tarfile.extractall` sin `filter=` (prioridad variable según el intérprete)

`experiments/verify_extraction.py` arma un tar con `../escapado_tar.txt`:

| comprobación | ruta escapada | por qué |
|---|---|---|
| `tarfile.extractall(destino)` sin `filter=`, Python 3.11.18 | **sí** | el filtro por defecto es `fully_trusted`: no valida `..` ni rutas absolutas (CVE-2007-4559) |
| el mismo código en 3.14 | no | `_get_filter_function(None)` devuelve `data_filter` desde 3.14 |

La diferencia está en el intérprete, no en el llamador, y por eso la severidad del
analizador depende de `sys.version_info`.

### 3. `shutil.unpack_archive` con zip: falso positivo

Esperaba zip slip y la prueba lo desmintió: `zipfile` descarta los componentes `..` y la
unidad antes de escribir, así que la ruta no escapa. Se corrigió la severidad en el
catálogo de `baja`.

## Qué queda fuera

El análisis encontró **candidatos verificables**, no una vulnerabilidad nueva. Los tres
mejor rankeados son comportamiento documentado o mitigado. La capa donde todavía no hay
respuesta es el núcleo en C (`_io`, `_pickle`, `_socket`, el intérprete), que no tiene
fuente `.py` y por lo tanto no entra en el AST: ahí hace falta fuzzing o pruebas
diferenciales entre versiones, no análisis estático.
