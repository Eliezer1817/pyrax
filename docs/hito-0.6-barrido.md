# PYRAX · barrido automático (hito 0.6)

Un proceso que recorre objetivos solo, guarda lo que encuentra y no repite lo que ya sabía.
Pensado para dejarlo corriendo de noche en Termux: sin red, sin librerías externas, y sin
que un objetivo roto corte la vuelta.

## Uso

```bash
python main.py sweep                        # los 21 perfiles, una vuelta (~7 s)
python main.py sweep --todos                # los 221 módulos de la stdlib (~52 s)
python main.py sweep --solo os --solo pickle
python main.py sweep --cada 30 --vueltas 16 # una vuelta cada media hora, 16 veces
```

De noche, con el proceso protegido de la suspensión de Android:

```bash
scripts/barrido-nocturno.sh 8 30   # 8 horas, una vuelta cada 30 minutos
```

A la mañana:

```bash
ls -t runs | head -1               # la última vuelta
cat "runs/$(ls -t runs | head -1)/informe.md"
```

## Qué guarda

| archivo | contenido |
|---|---|
| `runs/<fecha>/resumen.json` | la vuelta completa, para procesar o comparar |
| `runs/<fecha>/informe.md` | el informe para leer |
| `runs/hallazgos.jsonl` | registro acumulado, una línea por candidato, sin repetir |

El registro es la parte que importa: la clave es `objetivo + entrada + sink + nivel`, así que
una vuelta nueva solo agrega lo que no estaba. Si mañana aparece un candidato que ayer no
existía, es lo primero que se ve en el informe.

## Qué cuenta como crítico

La regla no cambia por correr de noche: **crítico es un fallo confirmado del intérprete**. Una
API peligrosa alcanzable con datos del llamador es alto. Por eso el barrido guarda desde `alto`
(ajustable con `--desde`) y el informe abre con «Críticos: 0» y el motivo escrito. Si algún día
un candidato llega a crítico, encabeza el informe con su cadena y su rúbrica.

Lo que sí puede cambiar entre vueltas es una sonda: un mecanismo que estaba refutado y pasa a
confirmado aparece en «Cambios» con el antes y el después.

## Primera corrida real

| modo | objetivos | analizados | nativos | altos | mecanismos | tiempo |
|---|---|---|---|---|---|---|
| perfiles | 21 | 21 | 0 | 29 | 14 | 7 s |
| `--todos` | 221 | 186 | 35 | 296 | 26 | 52 s |

Los 35 nativos son módulos sin código Python (`binascii`, `array`, `cmath`…): no es que estén
limpios, es que no hay `.py` que leer. El barrido los separa de los errores reales, que son
fallas de PYRAX y no del objetivo.

## Límites

- Es secuencial. Un `--todos` tarda 52 s; con sondas y oráculos, un poco más. Paralelizarlo es
  posible pero en Termux conviene no abrir procesos de más.
- Un objetivo nativo queda fuera: el núcleo en C no se lee con AST.
- El barrido acumula candidatos y mecanismos, no vulnerabilidades. Para pasar de candidato a
  hecho hace falta una entrada concreta, que es lo que hacen las sondas.
