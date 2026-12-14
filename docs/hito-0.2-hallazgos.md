# PYRAX · hallazgos del hito 0.2 (biblioteca estándar)

Candidatos detectados por alcanzabilidad estática. **No son vulnerabilidades confirmadas**: falta la entrada concreta que dispare cada cadena.

| objetivo | funciones | aristas | sinks | candidatos |
|---|---|---|---|---|
| `os` | 61 | 24 | 2 | 2 |
| `pathlib` | 117 | 103 | 1 | 2 |
| `pickle` | 124 | 235 | 2 | 0 |
| `json` | 23 | 7 | 0 | 0 |
| `zipfile` | 117 | 104 | 1 | 1 |
| `tarfile` | 134 | 274 | 3 | 13 |
| `shutil` | 47 | 42 | 3 | 1 |
| `subprocess` | 57 | 83 | 0 | 0 |
| `asyncio` | 952 | 678 | 2 | 1 |

Totales por severidad: alta 2, baja 16, media 2

## `os`

- **[alta] shell** · `os.popen` (os.py:978) → `subprocess.Popen` (os.py:987) · profundidad 0
  - cadena: `popen`
  - shell=True con argumentos externos es inyección de comandos
- **[alta] shell** · `os.popen` (os.py:978) → `subprocess.Popen` (os.py:993) · profundidad 0
  - cadena: `popen`
  - shell=True con argumentos externos es inyección de comandos

## `pathlib`

- **[baja] permisos** · `pathlib.Path.chmod` (pathlib.py:1128) → `os.chmod` (pathlib.py:1132) · profundidad 0
  - cadena: `chmod`
  - permisos amplios sobre archivos compartidos
- **[baja] permisos** · `pathlib.Path.lchmod` (pathlib.py:1134) → `os.chmod` (pathlib.py:1132) · profundidad 1
  - cadena: `lchmod → chmod`
  - permisos amplios sobre archivos compartidos

## `pickle`

Sin candidatos: ninguna función pública alcanza un sink del catálogo.

## `json`

Sin candidatos: ninguna función pública alcanza un sink del catálogo.

## `zipfile`

- **[media] rutas** · `zipfile.main` (zipfile.py:2571) → `zf.extractall` (zipfile.py:2609) · profundidad 0
  - cadena: `main`
  - atribuido por nombre de método: si el objeto es tarfile y no se pasa filter=, un ../ escapa en <3.14 (verificado con experiments/verify_extraction.py); si es zipfile, descarta los componentes '..'

## `tarfile`

- **[baja] permisos** · `tarfile.TarFile.chmod` (tarfile.py:2733) → `os.chmod` (tarfile.py:2739) · profundidad 0
  - cadena: `chmod`
  - permisos amplios sobre archivos compartidos
- **[baja] permisos** · `tarfile.TarFile.chown` (tarfile.py:2700) → `os.chown` (tarfile.py:2729) · profundidad 0
  - cadena: `chown`
  - cambio de dueño sobre archivos compartidos
- **[baja] rutas** · `tarfile.main` (tarfile.py:2976) → `tf.extractall` (tarfile.py:3034) · profundidad 0
  - cadena: `main`
  - atribuido por nombre de método: si el objeto es tarfile y no se pasa filter=, un ../ escapa en <3.14 (verificado con experiments/verify_extraction.py); si es zipfile, descarta los componentes '..'
- **[baja] permisos** · `tarfile.TarFile.extractall` (tarfile.py:2322) → `os.chmod` (tarfile.py:2739) · profundidad 1
  - cadena: `extractall → chmod`
  - permisos amplios sobre archivos compartidos
- **[baja] permisos** · `tarfile.TarFile.extractall` (tarfile.py:2322) → `os.chown` (tarfile.py:2729) · profundidad 1
  - cadena: `extractall → chown`
  - cambio de dueño sobre archivos compartidos
- **[baja] permisos** · `tarfile.TarFile.makelink_with_filter` (tarfile.py:2641) → `os.chmod` (tarfile.py:2739) · profundidad 2
  - cadena: `makelink_with_filter → _extract_member → chmod`
  - permisos amplios sobre archivos compartidos
- **[baja] permisos** · `tarfile.TarFile.makelink_with_filter` (tarfile.py:2641) → `os.chown` (tarfile.py:2729) · profundidad 2
  - cadena: `makelink_with_filter → _extract_member → chown`
  - cambio de dueño sobre archivos compartidos
- **[baja] permisos** · `tarfile.main` (tarfile.py:2976) → `os.chmod` (tarfile.py:2739) · profundidad 2
  - cadena: `main → extractall → chmod`
  - permisos amplios sobre archivos compartidos
- **[baja] permisos** · `tarfile.main` (tarfile.py:2976) → `os.chown` (tarfile.py:2729) · profundidad 2
  - cadena: `main → extractall → chown`
  - cambio de dueño sobre archivos compartidos
- **[baja] permisos** · `tarfile.TarFile.extract` (tarfile.py:2395) → `os.chmod` (tarfile.py:2739) · profundidad 3
  - cadena: `extract → _extract_one → _extract_member → chmod`
  - permisos amplios sobre archivos compartidos
- **[baja] permisos** · `tarfile.TarFile.extract` (tarfile.py:2395) → `os.chown` (tarfile.py:2729) · profundidad 3
  - cadena: `extract → _extract_one → _extract_member → chown`
  - cambio de dueño sobre archivos compartidos
- **[baja] permisos** · `tarfile.TarFile.makelink` (tarfile.py:2638) → `os.chmod` (tarfile.py:2739) · profundidad 3
  - cadena: `makelink → makelink_with_filter → _extract_member → chmod`
  - permisos amplios sobre archivos compartidos
- **[baja] permisos** · `tarfile.TarFile.makelink` (tarfile.py:2638) → `os.chown` (tarfile.py:2729) · profundidad 3
  - cadena: `makelink → makelink_with_filter → _extract_member → chown`
  - cambio de dueño sobre archivos compartidos

## `shutil`

- **[baja] permisos** · `shutil.chown` (shutil.py:1376) → `os.chown` (shutil.py:1406) · profundidad 0
  - cadena: `chown`
  - cambio de dueño sobre archivos compartidos

## `subprocess`

Sin candidatos: ninguna función pública alcanza un sink del catálogo.

## `asyncio`

- **[media] carrera** · `asyncio.windows_utils.pipe` (asyncio/windows_utils.py:32) → `tempfile.mktemp` (asyncio/windows_utils.py:34) · profundidad 0
  - cadena: `pipe`
  - TOCTOU: entre el nombre y el uso otro proceso puede crear el archivo


## Verificación de los dos candidatos de extracción

Un candidato no es un hallazgo hasta que se prueba. `experiments/verify_extraction.py`
arma un archivo con una ruta que intenta salir del destino y comprueba qué hace el
intérprete. Resultado en Python 3.11.18:

| comprobación | ruta escapada | por qué |
|---|---|---|
| `tarfile.extractall(destino)` sin `filter=` | **sí** | el filtro por defecto es `fully_trusted`: no valida `..` ni rutas absolutas (mecanismo de CVE-2007-4559) |
| `shutil.unpack_archive(archivo.zip, destino)` | no | `zipfile` descarta los componentes `..` y la unidad antes de escribir |

Del código de CPython 3.14: `_get_filter_function(None)` devuelve `data_filter`, así que
`extractall` sin `filter=` **sí** valida rutas. En 3.11 devuelve `fully_trusted`. La
diferencia está en el intérprete, no en el llamador.

Conclusión honesta: el análisis encontró **candidatos**, no una vulnerabilidad nueva.
Los dos que se verificaron son comportamiento documentado (y mitigado desde 3.14) o un
falso positivo a nivel de impacto. La capa peligrosa que queda fuera del alcance de
PYRAX es el núcleo en C (`_io`, `_pickle`, `_socket`), que no tiene fuente `.py`.
