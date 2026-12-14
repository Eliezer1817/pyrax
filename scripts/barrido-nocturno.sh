#!/usr/bin/env bash
# Barrido nocturno de PYRAX: corre vueltas hasta la mañana y deja todo en runs/.
# Uso:  scripts/barrido-nocturno.sh [horas] [minutos-entre-vueltas]
# Ej.:  scripts/barrido-nocturno.sh 8 30   -> 16 vueltas, una cada media hora
set -u
cd "$(dirname "$0")/.." || exit 1

HORAS="${1:-8}"
CADA="${2:-30}"
VUELTAS=$(( HORAS * 60 / CADA ))
if [ "$VUELTAS" -lt 1 ]; then VUELTAS=1; fi   # --vueltas 0 seria sin fin

# que Android no suspenda el proceso mientras corre
if command -v termux-wake-lock >/dev/null 2>&1; then termux-wake-lock; fi

python main.py sweep --todos --cada "$CADA" --vueltas "$VUELTAS" --progreso
ESTADO=$?

if command -v termux-wake-unlock >/dev/null 2>&1; then termux-wake-unlock; fi
echo "barrido terminado con estado $ESTADO · informes en runs/"
exit "$ESTADO"
