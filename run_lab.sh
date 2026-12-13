#!/bin/bash
# One-stop lab runner for Kali.   bash run_lab.sh ids | dash | attack [name] | all | check
#   ids     IDS on the loopback interface (default) or IFACE=eth0 bash run_lab.sh ids
#   dash    dashboard on http://127.0.0.1:5000
#   attack  portscan | synflood | icmpflood | all (default all), against TARGET (default 127.0.0.1)
#   all     starts ids + dash in the background, runs every attack, leaves them running
# The simulator and the IDS MUST use the same network path: loopback target <-> IFACE=lo.
# For a real second machine use:  IFACE=eth0 TARGET=<its private IP> bash run_lab.sh all
cd "$(dirname "$0")" || exit 1
PY=.venv/bin/python; [ -x "$PY" ] || PY=python3
IFACE=${IFACE:-lo}; TARGET=${TARGET:-127.0.0.1}
mkdir -p logs
case "$1" in
  ids)    exec sudo "$PY" main.py --iface "$IFACE" --detector "${DETECTOR:-both}" --bpf "not port 5000" ;;
  dash)   exec "$PY" -m dashboard.app ;;
  attack) exec sudo "$PY" lab/simulate_attack.py --attack "${2:-all}" --target "$TARGET" ;;
  check)  "$PY" -c "import scapy, flask, joblib, pandas, xgboost, sklearn; print('python deps OK')" ;
          ip -br addr; echo "IDS iface=$IFACE target=$TARGET (must match: lo<->127.0.0.1)" ;;
  all)    sudo -v || exit 1
          sudo "$PY" main.py --iface "$IFACE" --detector "${DETECTOR:-both}" --bpf "not port 5000" > logs/ids.log 2>&1 &
          "$PY" -m dashboard.app > logs/dashboard.log 2>&1 &
          sleep 6; echo "Dashboard: http://127.0.0.1:5000   (IDS log: logs/ids.log)"
          sudo "$PY" lab/simulate_attack.py --attack all --target "$TARGET"
          sleep 15; grep -E "ALERT|ERROR|WARNING" logs/ids.log | tail -20
          echo "IDS and dashboard are still running; stop with: sudo pkill -f main.py; pkill -f dashboard.app" ;;
  *)      sed -n 2,9p "$0" ;;
esac
