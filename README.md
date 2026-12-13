# Network-Intrusion-Detection-System

## Capture and Analysis Layer

Passive packet capture, per-source sliding-window counters, and per-flow features for
the team's detectors and ML model. It **only observes** traffic; it never sends or replays any.

## Setup
```bash
cd network-ids
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```
Windows live capture also needs [Npcap](https://npcap.com).

## Commands
```bash
pytest -q                                              # tests (no root needed)
python -m capture.sniffer --list-ifaces
python -m capture.sniffer --pcap-in logs/pcaps/x.pcap --print        # offline
sudo .venv/bin/python -m capture.sniffer --iface eth0 --count 20 --print   # live
sudo .venv/bin/python -m capture.sniffer --iface eth0 --timeout 30 --pcap-out logs/pcaps/t.pcap
sudo .venv/bin/python lab/record_session.py --iface vboxnet0 --label normal --duration 120
```
Other options: `--bpf "tcp port 80"`, `--count N`, `--timeout S`. Live capture needs root
(Linux/macOS) or an Administrator terminal (Windows).

## Docs
- `docs/interfaces.md`: record fields, stats keys, feature definitions, alert format
- `lab/SETUP.md`: isolated VM lab guide

## Detection and alert logging
```bash
python main.py --pcap-in logs/pcaps/x.pcap [--record-metrics]   # rules.py -> logs/alerts.csv
python alerts/logger.py tune --labels logs/labels.csv           # thresholds from labelled lab runs
python alerts/logger.py evaluate --labels logs/labels.csv
```
`rules.py` applies thresholds to the per-source window counters; `alerts/logger.py` writes
`logs/alerts.csv` and tunes/evaluates thresholds (`logs/thresholds.json`, tuned for one window length).

## ML detection
`main.py` runs the rule engine and the trained NSL-KDD model together (`--detector rule|ml|both`, default `both`;
`--ml-threshold 0.5`). `ml_detector.py` loads `actual_ml/models/` (binary XGBoost + multiclass Random Forest);
`capture/kdd_features.py` converts finished flows into the model's 16 features (service/flag/bytes per connection,
2-second window counts and rates). Alerts are written with `detector=ml` and mapped to `port_scan` / `syn_flood` /
`icmp_flood` (else `ml_anomaly`). Limits: ML alerts appear when a flow ends (RST, FIN/FIN or 30 s idle); the model was
trained on 1999-era traffic, so expect false positives on unusual-but-benign traffic and misses on attacks unlike NSL-KDD
(e.g. a ping flood with standard 56-byte payloads; the rule engine still catches that).

In `--detector both`, the ML detector also checks the rule engine's live per-source window: a borderline
ML call (multiclass says "normal", binary probability between 0.5 and 0.9) that would otherwise be dropped
is kept — and correctly named — when the rule engine independently matches an attack for that source right
now. See `ml_detector.py`'s module docstring and `docs/PROJECT_DETAILS.md` §4.3.

## Dashboard
A monitoring and analysis web UI. It never writes to `logs/alerts.csv` or the rule thresholds and never sends
or scans traffic. The one detector setting it can change is the ML decision threshold (Models page).
It has no login, so keep it on the default `127.0.0.1`.

```bash
pip install -r requirements.txt
python -m dashboard.app --demo      # sample data from a temp folder, "DEMO DATA" banner, http://127.0.0.1:5000
python -m dashboard.app             # real data from logs/
```
Options (or env `IDS_ALERTS_PATH`, `IDS_THRESHOLDS_PATH`, `IDS_LABELS_PATH`, `IDS_STATS_PATH`, `IDS_METRICS_PATH`,
`IDS_DASH_HOST`, `IDS_DASH_PORT`, `IDS_DASH_REFRESH`): `--alerts-path --thresholds-path --labels-path --stats-path
--metrics-path --host (127.0.0.1) --port (5000) --refresh-seconds (3) --demo`.
It binds to localhost by default. Exposing it on a network (`--host 0.0.0.0`) is your decision: there is no login.
All assets (including Chart.js 4.4.1 in `dashboard/static/vendor/`) are local; no internet is needed.

### Panels
- **Overview**: status strip (Live / No recent data / Demo, data age, window, tuned vs default thresholds); KPI cards;
  stacked alert timeline (empty slots are kept so quiet periods show); attack-type bars; top 5 sources (click = filter alerts);
  8 recent alerts; rule vs ML comparison (flagged by both / rule only / ML only); traffic panel if `traffic_stats.csv` exists.
- **Alerts**: filter by type, detector, partial IP and range; sortable columns; 25 per page; click a row for the detail drawer
  (explanation + why it fired); "N new alerts" pill instead of auto-reshuffling; CSV export of the current filter.
- **Evaluation**: per-run DETECTED / MISSED from `alerts.logger.evaluate_alerts`, false alarms, median delay,
  current thresholds, and strip plots of tuning counters per label with the threshold line.
- **Models**: ML model comparison (`actual_ml/README.md`'s two evaluation protocols, side by side) and a
  **detection threshold** control — a slider over 26 measured points (`actual_ml/threshold_sweep.py`) showing the
  accuracy/precision/recall/false-positive-rate at each one. **Apply to detector** saves the value to
  `logs/ml_threshold.json`; a running `main.py` picks it up without a restart, unless it was started with
  `--ml-threshold`.

### Files read
`logs/alerts.csv`, `logs/thresholds.json`, `logs/labels.csv`, `logs/tuning_metrics.csv`, optional `logs/traffic_stats.csv`.
Formats are those written by `alerts/logger.py`. A half-written last row is skipped; missing files give empty states.
Unknown attack types (e.g. a future ML label) are shown with a neutral "Other" style.

### Optional `traffic_stats.csv`
`timestamp,packets,bytes,tcp,udp,icmp,active_sources`, one row every few seconds; timestamp as `YYYY-MM-DD HH:MM:SS`
(host local) and counts **per interval**. The dashboard divides by the gap between rows to get per-second rates.
`main.py` does not write this file yet (needs a teammate).

### Severity
Calculated by the detection engine and stored in alerts.csv (`severity` column). Score = max(volume, speed) as a
multiple of the threshold (volume = observed ÷ threshold; speed = observed per second ÷ the rate the threshold
implies). Low < 5×, Medium < 25×, High < 100×, Critical ≥ 100×. ML alerts are rated from model confidence
(Low/Medium/High). Older rows without the column fall back to observed ÷ threshold or "Unrated".
"Last 5 min / 15 min / hour" are relative to the host's clock now, so replaying an old pcap needs the **All** range.
