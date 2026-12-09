#!/usr/bin/env bash
# Brings the three pieces up in order and keeps the container alive for as
# long as all three are running.
set -euo pipefail

TTY_PATH="${FLATSAT_TTY:-/tmp/flatsat/tty}"
SIM_ARGS="${SIM_ARGS:-}"
LOGDIR=/lab/logs
mkdir -p "$LOGDIR" "$(dirname "$TTY_PATH")"

say() { printf '[lab] %s\n' "$*"; }

say "starting the virtual FlatSat"
cd /lab/bench/sim
# --no-listen leaves 5010 free, because that port belongs to the sensor.
python3 -m flatsat_sim.cli --no-listen --symlink "$TTY_PATH" $SIM_ARGS \
  > "$LOGDIR/flatsat.log" 2>&1 &
SIM_PID=$!

# The pseudo-terminal takes a moment to exist, and the sensor dies if it
# starts before the port is there.
for _ in $(seq 1 50); do
  [ -e "$TTY_PATH" ] && break
  sleep 0.2
done
if [ ! -e "$TTY_PATH" ]; then
  say "the FlatSat never opened $TTY_PATH. Its log:"
  cat "$LOGDIR/flatsat.log"
  exit 1
fi
say "virtual FlatSat up, port $TTY_PATH"

say "starting the Space IDS"
cd /lab/bench/ids
# 0.0.0.0 so the sensor console is reachable from outside the container.
python3 -m pwnsat_ids.cli run --port "$TTY_PATH" --host 0.0.0.0 \
  > "$LOGDIR/ids.log" 2>&1 &
IDS_PID=$!

for _ in $(seq 1 60); do
  (echo > /dev/tcp/127.0.0.1/5010) >/dev/null 2>&1 && break
  sleep 0.25
done
say "Space IDS up, console on 5011 and frames on 5010"

say "starting PWNSAT C3"
cd /lab/bench/c3
python3 -m uvicorn backend.app:app --app-dir . --host 0.0.0.0 --port 8000 \
  > "$LOGDIR/c3.log" 2>&1 &
C3_PID=$!

cat <<BANNER

  The lab is up.

    Ground console    http://127.0.0.1:8000     operator / pwnsat
    Sensor console    http://127.0.0.1:5011

    The exercises     docker compose exec lab bash
                      cd /lab/attacks
    The challenges    /lab/challenges
    The logs          /lab/logs

BANNER

# If one of the three dies, the container goes with it: half a lab is more
# confusing than one that is off.
trap 'kill $SIM_PID $IDS_PID $C3_PID 2>/dev/null || true' TERM INT
wait -n $SIM_PID $IDS_PID $C3_PID
say "one of the three pieces exited. Look in /lab/logs to see which."
kill $SIM_PID $IDS_PID $C3_PID 2>/dev/null || true
exit 1
