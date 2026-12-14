# PYRAX · candidatos críticos

10 filas, 10 candidatos, 5 mecanismos y 2 familias sobre 21 objetivos. Las filas cuentan entradas: seis alias de la misma llamada son seis filas y un mecanismo.

Un crítico acá significa ejecución de código o control del proceso **con datos del llamador**: no es un fallo por sí solo, es la superficie donde un fallo se vuelve grave.

| objetivo | entrada | sink | prioridad | alcance | razón |
|---|---|---|---|---|---|
| `os` | `os.execl` | `os.exec` | 12.0 | 190 | os.exec* reemplaza el proceso; con argumentos externos permite ejecución arbitraria |
| `os` | `os.execle` | `os.exec` | 12.0 | 190 | os.exec* reemplaza el proceso; con argumentos externos permite ejecución arbitraria |
| `os` | `os.execlp` | `os.exec` | 12.0 | 190 | os.exec* reemplaza el proceso; con argumentos externos permite ejecución arbitraria |
| `os` | `os.execlpe` | `os.exec` | 12.0 | 190 | os.exec* reemplaza el proceso; con argumentos externos permite ejecución arbitraria |
| `os` | `os.execvp` | `os.exec` | 12.0 | 190 | os.exec* reemplaza el proceso; con argumentos externos permite ejecución arbitraria |
| `os` | `os.execvpe` | `os.exec` | 12.0 | 190 | os.exec* reemplaza el proceso; con argumentos externos permite ejecución arbitraria |
| `os` | `os.popen` | `os.popen` | 12.0 | 190 | pasa la cadena a /bin/sh con shell=True; verificado que ejecuta el segundo comando |
| `os` | `os.popen` | `subprocess.Popen` | 12.0 | 190 | shell=True con argumentos externos es inyección de comandos |
| `pickle` | `pickle._load` | `pickle.load` | 10.0 | 9 | deserializar datos no confiables ejecuta código arbitrario. En este intérprete `load` se r |
| `pickle` | `pickle._loads` | `pickle.loads` | 10.0 | 9 | deserializar datos no confiables ejecuta código arbitrario. En este intérprete `loads` se  |
