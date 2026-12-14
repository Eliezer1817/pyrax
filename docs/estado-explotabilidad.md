# ¿Hay algo explotable?

Estado al cierre del hito 0.2. Respuesta corta: **no hay una vulnerabilidad explotable
confirmada**. Hay un mecanismo explotable verificado que es comportamiento documentado.

## Qué se revisó

Se buscaron todas las llamadas a sinks con argumento **no constante** en la biblioteca
estándar: 80 sitios (`eval` 20, `exec` 23, `loads` 13, `popen` 3, `system` 7, `extractall` 3,
el resto `extract`/`unpack_archive`). Cada uno se leyó para ver si el dato llega de afuera y
si hay una guarda.

## Los tres que parecían peligrosos y no lo son

| sitio | por qué no es explotable |
|---|---|
| `pydoc.py:2149` `eval(request)` | inalcanzable salvo que `request` sea exactamente `'True'`, `'False'` o `'None'`: hay una guarda antes. El analizador lo marca igual, y por eso un candidato no es un hallazgo. |
| `logging/config.py:149-155` `eval(klass)`, `eval(args)`, `eval(kwargs)` | operan sobre el archivo de configuración que la propia aplicación pasa a `fileConfig()`. Es configuración como código, documentado; el atacante tendría que controlar ese archivo. |
| `bdb`, `pdb`, `code`, `runpy`, `doctest`, `timeit`, `profile`, `cProfile` | ejecutar el código que se les da es su función. |

El resto de la lista son envoltorios por diseño (`multiprocessing` con conexiones de
confianza, `pipes` obsoleto, `mailcap` sobre `~/.mailcap`) o código de macOS.

## El mecanismo que sí se verificó

`http.server.CGIHTTPRequestHandler.run_cgi` arma el nombre del script desde la URL y lo
ejecuta con `os.execve`. `experiments/verify_cgi.py` lo confirma: un `GET` a
`/cgi-bin/echo.py` ejecuta el archivo y devuelve su salida.

Un detalle que apareció al probarlo: `run_cgi` baja privilegios a `nobody` antes de ejecutar,
así que el hijo no puede atravesar un directorio que no sea legible por ese usuario. Eso
limita el daño, no lo elimina: si el script es accesible, se ejecuta igual.

No es un bug: es lo que hace CGI. La documentación avisa que el manejador no es seguro y
desde 3.14 está obsoleto. Es explotable solo si una aplicación expone ese manejador con
CGI activado y tiene archivos ejecutables en `cgi-bin`. La mitigación no es un parche, es no
usarlo.

## Qué falta para encontrar uno de verdad

1. **Hito 0.4**: ejecutar cada candidato con una entrada generada y confirmarlo o
   descartarlo solo. Sin eso, la lista sigue siendo de candidatos.
2. **Guardas**: el caso de `pydoc` muestra que hace falta leer las condiciones que protegen
   al sink. Sin eso hay falsos positivos que se comen el tiempo.
3. **Datos de red**: los módulos de parseo (`urllib.parse`, `email`, `http.cookiejar`,
   `csv`, `configparser`, `plistlib`) son donde la entrada externa llega de verdad a lógica
   en Python.
