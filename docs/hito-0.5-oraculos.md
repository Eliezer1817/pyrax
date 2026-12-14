# PYRAX · banco de oráculos (hito 0.5)

Python 3.11.18 · 15 oráculos · cumplen 15 · fallan 0 · no aplican 0

Un oráculo compara el intérprete contra la especificación, no busca sinks: es lo que permite ver un parseo equivocado, que es donde viven los fallos de la capa Python.

| oráculo | módulo | familia | requisito | severidad | veredicto | observado |
|---|---|---|---|---|---|---|
| `url-control-chars` | `urllib.parse` | especificacion | los caracteres de control iniciales no ocultan el esquema | alto | **cumple** | scheme='https' |
| `url-punto-y-coma` | `urllib.parse` | especificacion | el ';' no separa parámetros de consulta | medio | **cumple** | [('a', '1;b=2')] |
| `url-join-host` | `urllib.parse` | especificacion | una URL con // cambia de host | alto | **cumple** | https://evil.example/x |
| `http-crlf-cabeceras` | `http.client` | especificacion | un host o una ruta con CRLF no pueden inyectar cabeceras | critico | **cumple** | 3 casos rechazados |
| `html-comillas` | `html` | especificacion | html.escape escapa las dos comillas | alto | **cumple** | &quot;&#x27; |
| `email-una-arroba` | `email` | especificacion | una dirección con dos '@' no se resuelve al último | medio | **cumple** | ('', '') |
| `ip-ceros` | `ipaddress` | especificacion | '010.1.1.1' se rechaza | medio | **cumple** | ValueError |
| `base64-estricto` | `base64` | especificacion | validate=True rechaza caracteres fuera del alfabeto | bajo | **cumple** | Error |
| `prop-url` | `urllib.parse` | propiedad | urlunsplit(urlsplit(u)) == u | alto | **cumple** | 7 URLs |
| `prop-html` | `html` | propiedad | unescape(escape(s)) == s | medio | **cumple** | 305 cadenas |
| `prop-csv` | `csv` | propiedad | writer y reader conservan los campos | medio | **cumple** | 3 filas |
| `prop-shlex` | `shlex` | propiedad | split(join(x)) == x | bajo | **cumple** | 6 listas |
| `prop-plist` | `plistlib` | propiedad | dumps y loads conservan tipos | medio | **cumple** | dict de 6 claves |
| `prop-json` | `json` | propiedad | dumps y loads conservan tipos | bajo | **cumple** | dict de 6 claves |
| `ver-tar-filter` | `tarfile` | version | data_filter rechaza un '../' | alto | **cumple** | data_filter rechazó: OutsideDestinationError |

## Discrepancias con la especificación

Ninguna: todos los oráculos coinciden con lo esperado en este intérprete.

