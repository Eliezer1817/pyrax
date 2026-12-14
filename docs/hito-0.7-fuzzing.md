# PYRAX · fuzzing dirigido

Python 3.11.18 · 22 casos · 0 hallazgos

Un **crash** es un fallo del intérprete: debería rechazar la entrada, no morir. Va crítico. Un **cuelgue** o un **error interno** (una excepción que el parser no documenta) van alto. Un **rechazo** es el parser haciendo su trabajo.

## Sin hallazgos

Ningún caso hizo morir, colgar ni romper de forma rara al intérprete.

## Reparto

- crash: 0
- cuelgue: 0
- error interno: 0
- rechazo esperado: 6
- acepta la entrada: 16
- límite del runner: 0

## Límites

- 22 casos escritos a mano contra clases de fallo conocidas: encuentran lo que se les parece, no lo que no se le ocurrió a quien los escribió.
- El runner corta a los 3 s y 512 MB: un cuelgue más lento que eso aparece como cuelgue igual, pero un consumo moderado no se mide.
- Los casos viven en el subproceso: si el intérprete muere, el índice impreso en stderr dice qué variante fue.

## Fuzzing por mutación

10 semillas válidas × 400 mutantes = 4000 entradas generadas sin azar, cada semilla en un solo subproceso que imprime el índice del mutante en stderr: si el intérprete muere, ese número lo identifica.

- crash: 0
- cuelgue: 0
- error interno: 0
- rechazo esperado: 0
- acepta: 10

Reproducir una semilla concreta:

```bash
python main.py fuzz --caso mutar-json --timeout 5
```

## Falsos positivos que encontré en mi propia herramienta

La primera corrida dio 2 cuelgues y 3 errores internos. Ninguno era del intérprete:

1. Los dos cuelgues eran el **trazador del runner de 0.3**, que instrumenta cada evento y con entradas de megabytes pesa más que el parser. Medido sin instrumentación: `html.parser` crece ×2,00 por cada duplicación (lineal) y `configparser` ×2,4 (levemente superlineal), muy lejos de cuadrático. El fuzzing ahora corre crudo, con rlimits y sin traza.
2. Los tres errores internos eran `_csv.Error` (límite de campo, 131.072 bytes) y `tarfile.ReadError` (checksum): la entrada rechazada, no un hueco. Además mi cabecera tar estaba mal armada. La clasificación ahora acepta cualquier excepción del propio módulo como rechazo y solo llama error interno a lo que no debería salir de un parser (`SystemError`, `struct.error`, `AssertionError`).
