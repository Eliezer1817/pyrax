# PYRAX · candidatos en el techo estático

## La regla

Crítico se reserva para un **fallo confirmado del intérprete**: que haga algo incorrecto con una entrada válida. Una API peligrosa alcanzable con datos del llamador es la superficie donde un fallo se vuelve grave, no el fallo, así que es **alto**. El análisis estático no puede confirmar un fallo y su techo es alto.

## Hoy: 0 críticos

Ninguno. No hay fallo confirmado del intérprete en los 21 objetivos.

## La cima en alto: 29 filas, 29 candidatos, 14 mecanismos, 4 familias

Las filas cuentan entradas: seis alias de la misma llamada son seis filas y un mecanismo.

| objetivo | entrada | sink | prioridad | alcance | razón |
|---|---|---|---|---|---|
| `os` | `os.execl` | `os.exec` | 9.0 | 190 | os.exec* reemplaza el proceso; con argumentos externos permite ejecución arbitraria |
| `os` | `os.execle` | `os.exec` | 9.0 | 190 | os.exec* reemplaza el proceso; con argumentos externos permite ejecución arbitraria |
| `os` | `os.execlp` | `os.exec` | 9.0 | 190 | os.exec* reemplaza el proceso; con argumentos externos permite ejecución arbitraria |
| `os` | `os.execlpe` | `os.exec` | 9.0 | 190 | os.exec* reemplaza el proceso; con argumentos externos permite ejecución arbitraria |
| `os` | `os.execvp` | `os.exec` | 9.0 | 190 | os.exec* reemplaza el proceso; con argumentos externos permite ejecución arbitraria |
| `os` | `os.execvpe` | `os.exec` | 9.0 | 190 | os.exec* reemplaza el proceso; con argumentos externos permite ejecución arbitraria |
| `os` | `os.popen` | `os.popen` | 9.0 | 190 | pasa la cadena a /bin/sh con shell=True; verificado que ejecuta el segundo comando |
| `os` | `os.popen` | `subprocess.Popen` | 9.0 | 190 | shell=True con argumentos externos es inyección de comandos |
| `pathlib` | `pathlib.Path.rmdir` | `os.rmdir` | 7.5 | 8 | borra un directorio con una ruta que puede venir de afuera |
| `pathlib` | `pathlib.Path.unlink` | `os.unlink` | 7.5 | 8 | borra un archivo: con una ruta de afuera destruye datos ajenos al módulo |
| `pickle` | `pickle._load` | `pickle.load` | 7.5 | 9 | deserializar datos no confiables ejecuta código arbitrario. En este intérprete `load` se r |
| `pickle` | `pickle._loads` | `pickle.loads` | 7.5 | 9 | deserializar datos no confiables ejecuta código arbitrario. En este intérprete `loads` se  |
| `tarfile` | `tarfile.TarFile.makelink_with_filter` | `os.unlink` | 6.0 | 3 | borra un archivo: con una ruta de afuera destruye datos ajenos al módulo |
| `tarfile` | `tarfile.TarFile.makelink` | `os.unlink` | 4.0 | 3 | borra un archivo: con una ruta de afuera destruye datos ajenos al módulo |
| `tarfile` | `tarfile.TarFile.extract` | `os.unlink` | 2.4 | 3 | borra un archivo: con una ruta de afuera destruye datos ajenos al módulo |
| `tarfile` | `tarfile.TarFile.extractall` | `os.unlink` | 2.4 | 3 | borra un archivo: con una ruta de afuera destruye datos ajenos al módulo |
| `shutil` | `shutil.move` | `os.unlink` | 7.5 | 12 | borra un archivo: con una ruta de afuera destruye datos ajenos al módulo |
| `shutil` | `shutil.rmtree` | `os.rmdir` | 7.5 | 12 | borra un directorio con una ruta que puede venir de afuera |
| `shutil` | `shutil.unpack_archive` | `shutil.unpack_archive` | 7.5 | 12 | delega en tarfile/zipfile: tarfile valida rutas desde 3.14 y zipfile descarta '..'. Como A |
| `shutil` | `shutil.move` | `os.rmdir` | 5.0 | 12 | borra un directorio con una ruta que puede venir de afuera |
| `shutil` | `shutil.rmtree` | `os.unlink` | 5.0 | 12 | borra un archivo: con una ruta de afuera destruye datos ajenos al módulo |
| `subprocess` | `subprocess.call` | `subprocess.call` | 7.5 | 28 | riesgo alto solo con shell=True o con argv armado a mano. Como API pública el nivel baja:  |
| `subprocess` | `subprocess.check_call` | `subprocess.check_call` | 7.5 | 28 | riesgo alto solo con shell=True o con argv armado a mano. Como API pública el nivel baja:  |
| `subprocess` | `subprocess.check_output` | `subprocess.check_output` | 7.5 | 28 | riesgo alto solo con shell=True o con argv armado a mano. Como API pública el nivel baja:  |
| `subprocess` | `subprocess.run` | `subprocess.run` | 7.5 | 28 | riesgo alto solo con shell=True o con argv armado a mano. Como API pública el nivel baja:  |
| `asyncio` | `asyncio.base_events.BaseEventLoop.create_datagram_endpoint` | `os.remove` | 6.0 | 3 | borra un archivo: con una ruta de afuera destruye datos ajenos al módulo |
| `http` | `http.server.CGIHTTPRequestHandler.run_cgi` | `os.execve` | 3.75 | 15 | os.exec* reemplaza el proceso; con argumentos externos permite ejecución arbitraria |
| `http` | `http.server.CGIHTTPRequestHandler.do_POST` | `os.execve` | 2.5 | 15 | os.exec* reemplaza el proceso; con argumentos externos permite ejecución arbitraria |
| `http` | `http.server.CGIHTTPRequestHandler.send_head` | `os.execve` | 2.5 | 15 | os.exec* reemplaza el proceso; con argumentos externos permite ejecución arbitraria |
