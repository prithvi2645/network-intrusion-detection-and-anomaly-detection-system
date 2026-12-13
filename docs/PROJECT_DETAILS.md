# Network-Intrusion-Detection-System — Project Details

A passive network intrusion detection system (IDS): it watches traffic and flags likely attacks
using two independent detectors — fixed-threshold rules and a trained ML model — then logs and
displays what it saw. At every layer, the same rule holds: it only **observes**. Nothing in the
codebase sends, forges, replays, or blocks a single packet.

This document walks every part of the project, in the order a packet actually moves through it,
in enough detail to explain *why* each piece was built the way it was.

---

## 1. Architecture at a glance

```
packets --> capture/sniffer.py --> PacketRecord
                                      |
                 +--------------------+--------------------+
                 |                                         |
       SourceWindowTracker (10s)                 FlowTracker + Kdd features
       capture/flow_tracker.py                   capture/flow_tracker.py,
                 |                                capture/kdd_features.py
                 v                                         v
            rules.py                               ml_detector.py
       (threshold check)                       (binary XGBoost + multiclass RF)
                 |                                         |
                 |          <---- corroboration ---->       |
                 +--------------------+--------------------+
                                      v
                            alerts/logger.py
                               (alerts.csv)
                                      |
                                      v
                              dashboard/ (reads only)
```

One `PacketRecord` feeds two independent trackers, which feed two independent detectors. Either
detector can run alone (`--detector rule|ml|both`). As of this update, when both run together the
ML detector can also check the rule engine's live window for corroborating evidence (see §4.3)
before deciding whether to drop a borderline call.

| Layer | What it does |
|---|---|
| **Capture** | Scapy turns raw frames into a small `PacketRecord` (IPs, ports, TCP flags, length). Works live or from a saved `.pcap`. |
| **Analysis** | Two views of the same packets: a per-source sliding window (counts/rates, for rules) and bidirectional flows (connection-shaped features, for the ML model). |
| **Detection** | A rule engine (fixed/tunable thresholds: distinct ports, SYNs, ICMP echoes) and an ML model (XGBoost trained on NSL-KDD) run in parallel, and can now corroborate each other. |
| **Alerting** | Both detectors write to the same CSV in the same shape. A cooldown collapses a flood into one alert per source per attack type. |
| **Dashboard** | Flask app that only *reads* the log files — overview, alert table, model comparison (with an interactive threshold explorer), and an evaluation view scored against labelled lab runs. |

---

## 2. Capture layer

**Files:** `capture/packet_record.py`, `capture/sniffer.py`

Every other module depends on exactly one small, library-independent type, `PacketRecord`:

| Field | Type | Notes |
|---|---|---|
| timestamp | float | capture time (epoch seconds) |
| src_ip, dst_ip | str | IPv4 only |
| proto | str | `TCP`, `UDP`, `ICMP`, `OTHER` |
| src_port, dst_port | int \| None | None unless TCP/UDP |
| tcp_flags | str | letters in fixed order `S F R P A U E C`, e.g. `"S"`, `"SA"`, `"FA"` |
| length | int | IP total length, bytes |
| icmp_type | int \| None | 8 = echo request, 0 = echo reply |

`packet_to_record()` drops anything that isn't IPv4 (ARP, IPv6) and classifies the rest.
`read_pcap()` replays a saved capture in file order, so the whole detection stack can run offline
against a `.pcap` — this is how the test suite and the demo both avoid needing root. `start_capture()`
wraps Scapy's `sniff()`, refuses to run without admin/root rights, and can optionally mirror the raw
capture to a pcap file while delivering records to a callback.

```bash
python -m capture.sniffer --list-ifaces
python -m capture.sniffer --pcap-in logs/pcaps/x.pcap --print
sudo .venv/bin/python -m capture.sniffer --iface eth0 --timeout 30 --pcap-out logs/pcaps/t.pcap
```

**Why Scapy:** it gives a working cross-platform sniff/pcap-read path (Npcap on Windows, libpcap on
Linux/macOS) without hand-rolling raw sockets, and its layer objects (`IP`, `TCP`, `UDP`, `ICMP`) are
exactly what `packet_to_record()` pattern-matches against.

---

## 3. Windows & flows

**File:** `capture/flow_tracker.py` — two different shapes cut from the same packet stream.

### 3.1 Per-source sliding window (feeds the rule engine)

`SourceWindowTracker` keeps every packet from each source IP for the last `window_seconds`
(default 10s) of **packet time**, not wall-clock time — replaying the same pcap twice always
produces identical counters. Internally each source is a deque of compact event tuples plus
running counters, so adding a packet and expiring old ones are both O(1) amortized.

| Key | Meaning |
|---|---|
| packet_count, byte_count | packets / IP bytes from this source in the window |
| distinct_dst_ports, distinct_dst_ips | unique destinations contacted — the port-scan signal |
| syn_count | pure SYN (SYN set, ACK not set) — the SYN-flood signal |
| icmp_echo_request_count | ICMP type 8 — the ping-flood signal |
| synack_count, ack_count, rst_count, udp_count | supporting counters |

### 3.2 Bidirectional flows (feeds the ML model)

`FlowTracker` groups packets into direction-independent 5-tuple flows (`(proto, endpoint_a,
endpoint_b)`, sorted so either direction hashes the same). A flow closes on a TCP `RST`, on `FIN`
seen in **both** directions, or after `idle_timeout` (default 30s) with no packets — which is also
why ML alerts lag behind the rule engine: the model only sees a connection once it has actually
finished.

### 3.3 From a flow to 16 NSL-KDD-style features

`capture/kdd_features.py` (`KddFeatureExtractor`) bridges a raw flow and what the trained model
expects:

- Per connection: `protocol_type`, a guessed `service` (port → name table, e.g. 80/443→`http`, else
  `private`/`other`), a reconstructed KDD connection `flag` (`SF`, `S0`, `REJ`, `RSTO`, … derived
  from which SYNs/RSTs/FINs were seen in which direction), `duration`, and byte counts with the
  estimated TCP/UDP/ICMP header size subtracted out so they approximate payload bytes.
- Over a trailing **2-second window** of connections to the same destination: `count`,
  `srv_count`, error rates, and same/different-service rates.

**Why only 16 of NSL-KDD's 41 features:** the other 25 (`num_failed_logins`, `root_shell`, the
`dst_host_*` 100-connection host window, …) need either payload/session content this project never
inspects, or a feature window shaped differently from what a live sniffer can cheaply keep. The 16
kept here are exactly the ones derivable from headers plus a short time window. §6 has a measured
consequence of this choice — and of trying to go further than it.

---

## 4. Detection

### 4.1 Rule-based detector

**File:** `rules.py` — fixed thresholds over the sliding-window counters above.

`RuleBasedDetector.process_record()` updates the window for the packet's source, reads its current
counters, and checks three independent thresholds:

| Attack | Metric checked | Default threshold |
|---|---|---|
| port_scan | scan_distinct_ports (ports probed on one target host; replies such as RST/ACK or SYN/ACK never count) | 20 per window |
| syn_flood | syn_top_target_count (pure SYNs to one host:port) | 100 per window |
| icmp_flood | icmp_echo_request_count (echo requests only) | 50 per window |

Rules fire strictly greater-than and each reads only its own protocol-specific counter, so they
cannot override one another (a scan sends one SYN per port, a flood many to one port; a source that
does both gets both alerts). `resolve_attacks()` returns them strongest first (largest
observed/threshold). A per-`(source, attack type)`
cooldown (default 10s) then collapses a sustained flood into one alert per cooldown window instead
of one per packet.

Thresholds aren't hardcoded guesses forever: `alerts/logger.py tune` (§7) derives them from
labelled lab traffic and writes `logs/thresholds.json`, which `load_thresholds()` picks up
automatically — tied to the window length they were tuned with, so a mismatched `--window` is
rejected rather than silently misapplied.

**The tuning math, exactly** (`alerts/logger.py`'s `suggest_threshold()`): for one attack type,
take every labelled window's value of the relevant counter, split into `normal` and `attack`
windows, and:

- **Clean separation** (the largest `normal` value is below the attack windows' low end — the 5th
  percentile, `ATTACK_LOW_PCT = 5`, not the minimum, so one slow/partial window doesn't set the
  bar): threshold = `max_normal * margin` (default `margin = 1.5`), capped at the midpoint between
  `max_normal` and the attack low end so there's headroom on both sides, and never less than
  `max_normal + 1`.
- **Overlap** (normal and attack windows' values overlap): fall back to the 99th percentile of
  normal traffic, which keeps false alarms rare at the cost of some recall — `evaluate_threshold()`
  reports exactly what that recall cost is.
- Either way, the result is never allowed below a per-attack safety floor
  (`MIN_THRESHOLDS = {port_scan: 10, syn_flood: 50, icmp_flood: 50}`) — without it, a normal run
  that never touches a counter (max 0) would suggest a threshold of ~1 and alert on a couple of
  stray packets. The suggested threshold is always rounded up (`math.ceil`) to the next integer.
- `evaluate_threshold()` then reports precision/recall/F1/FPR for that exact threshold using a real
  confusion matrix over the labelled windows (TP/FN among the attack's own windows, FP/TN among
  `normal` windows — and for `syn_flood` specifically, `port_scan` windows count as negatives too
  when scan precedence is modelled, so a scan that still trips the SYN-flood rule is counted
  honestly as a false positive rather than silently ignored).

**The evaluation math, exactly** (`alerts/logger.py`'s `evaluate_alerts()`): for each labelled
attack run, a hit is any alert of that exact `attack_type` from that exact source (or any source,
if the label left it blank) whose timestamp falls in `[start, end + grace_sec]` (default
`grace_sec = 10`, since the cooldown and window length mean a real detection can lag slightly
behind the run's own end). It reports `detected` (bool), `delay_sec` (time from run start to the
first matching alert), and `also_fired` (any other alert types the same source triggered during
the run — useful for spotting a rule that's too trigger-happy). For a labelled `normal` run, every
alert in `[start, end]` from a matching source counts as a false alarm, listed by type. This is
exactly what the dashboard's **Evaluation** panel renders per run.

### 4.2 ML detector

**File:** `ml_detector.py` — a trained classifier running on finished flows, in parallel with the
rule engine.

Two models, called in sequence on every finished flow:

1. **Binary gate** — XGBoost, attack vs. normal, on the 16 features from §3.3. Below
   `prob_threshold` (default 0.5, `--ml-threshold` on the CLI) the flow is dropped.
2. **Multiclass namer** — Random Forest or XGBoost (see §6), picks `DoS` / `Probe` / `R2L` / `U2R` /
   `normal` for flows the gate flagged.

The multiclass label doesn't map cleanly onto the rule engine's vocabulary (a SYN scan often reads
as `DoS` to a model trained on 1999 traffic), so `attack_type_for()` decides the final *dashboard*
label from protocol and window shape first — ICMP → `icmp_flood`; many distinct services hit →
`port_scan`; otherwise `DoS` → `syn_flood` — and only falls back to `ml_anomaly` (suppressed by
default; `--ml-unclassified` to show it, since it's noisy on loopback where the sensor also sees its
own dashboard traffic).

ICMP gets special handling: the flow tracker merges every ping between two hosts into one
bidirectional flow, but NSL-KDD (and a real ping flood) treats each echo as its own connection, so
the ML detector counts every echo *request* as a separate one-packet flow and ignores replies, so
the host answering pings is never blamed for them.

### 4.3 Rule ↔ ML corroboration (new)

Previously, a flow the multiclass model called `"normal"` was only kept as an alert if the binary
model's attack probability was ≥ 0.9 (`DISAGREE_MIN_PROB`) — a flow the binary gate thought was
*maybe* an attack (probability between 0.5 and 0.9) but the multiclass step called normal was
simply dropped.

`MLDetector` now accepts an optional `corroborate` hook: given a source IP, it returns the rule
engine's current attack match for that source (e.g. `"port_scan"`), or `None`. `main.py` wires this
to the already-running `RuleBasedDetector`'s live window:

```python
def corroborate(source_ip):
    stats = det.tracker.get_stats(source_ip)
    hits = resolve_attacks(stats, det.thresholds)
    return hits[0] if hits else None

ml = MLDetector(prob_threshold=a.ml_threshold, corroborate=corroborate)
```

When a borderline call would normally be dropped, it's rescued — and correctly *named* after the
rule match — if the rule engine's independent live window for that same source matches an attack
pattern right now:

```python
rule_attack = self.corroborate(flow.src_ip) if self.corroborate else None
if str(name) == "normal" and probs[i] < DISAGREE_MIN_PROB and rule_attack is None:
    continue
attack = rule_attack or attack_type_for(str(name), rows[i])
```

This is a genuine ensemble improvement, not a retrained model: the rule engine's window counters
(distinct ports touched, SYN counts *per source IP over time*) have no equivalent in NSL-KDD's
per-connection rows at all — the dataset has no source-IP column and no cross-row timestamp, so
there's no way to add this signal *into the trained model*. Fusing it at the live decision layer,
where both detectors are already running on the real packet stream, is the only place it can
actually be used. The resulting alert dict carries a `corroborated: true/false` field in memory;
the persisted `alerts.csv` schema is deliberately untouched (see §7) so existing log files keep
working.

Each detector still runs standalone if the other is disabled (`--detector ml` alone still runs the
rule engine internally — cheaply, just to keep the window current — but never logs its own alerts).

A regression test (`tests/test_ml_detector.py::test_rule_engine_corroboration_rescues_a_borderline_call`)
stubs the model's `predict_proba`/`predict` to deterministically produce exactly this disagreement,
and checks the alert is dropped without the hook and rescued with it.

---

## 5. Model training

**File:** `actual_ml/train_model.py` — NSL-KDD, the same 16 features as §3.3, three model families
compared, under two different evaluation protocols (§6).

**Dataset:** NSL-KDD's `KDDTrain+` (125,973 rows) and `KDDTest+` (22,544 rows) — a cleaned-up
successor to the 1999 DARPA/KDD Cup'99 capture that removed KDD'99's huge duplicate-row bias. Each
row is one network connection with 41 raw columns plus a `label` and a `difficulty` score (dropped;
unused). Columns 1–41, in file order: `duration, protocol_type, service, flag, src_bytes,
dst_bytes, land, wrong_fragment, urgent, hot, num_failed_logins, logged_in, num_compromised,
root_shell, su_attempted, num_root, num_file_creations, num_shells, num_access_files,
num_outbound_cmds, is_host_login, is_guest_login, count, srv_count, serror_rate, srv_serror_rate,
rerror_rate, srv_rerror_rate, same_srv_rate, diff_srv_rate, srv_diff_host_rate, dst_host_count,
dst_host_srv_count, dst_host_same_srv_rate, dst_host_diff_srv_rate, dst_host_same_src_port_rate,
dst_host_srv_diff_host_rate, dst_host_serror_rate, dst_host_srv_serror_rate, dst_host_rerror_rate,
dst_host_srv_rerror_rate`. Only the 16 listed in §3.3 are actually used (see "two things that were
tried and rejected" below for why the other 25 are deliberately left out).

**Label rollup** (`ATTACK_MAP` in `actual_ml/train_model.py`) — every raw NSL-KDD attack name maps
to one of four categories, plus `normal`:

| Category | Attack names |
|---|---|
| **DoS** | back, land, neptune, pod, smurf, teardrop, apache2, udpstorm, processtable, mailbomb, worm |
| **Probe** | ipsweep, nmap, portsweep, satan, mscan, saint |
| **R2L** | ftp_write, guess_passwd, imap, multihop, phf, spy, warezclient, warezmaster, sendmail, named, snmpgetattack, snmpguess, xlock, xsnoop, httptunnel |
| **U2R** | buffer_overflow, loadmodule, perl, rootkit, ps, sqlattack, xterm |

`apache2, udpstorm, processtable, mailbomb, worm, mscan, saint, sendmail, named, snmpgetattack,
snmpguess, xlock, xsnoop, httptunnel, ps, sqlattack, xterm` (17 names) appear **only** in
`KDDTest+`, never in `KDDTrain+` — that's the "17 attack types absent from training" §6 keeps
coming back to. `binary` is then just `category != "normal"`.

**Preprocessing:** a single `sklearn` `Pipeline` per model — `ColumnTransformer` one-hot-encodes
the three categorical columns (`protocol_type`, `service`, `flag`) with `handle_unknown="ignore"`
so an unseen service never crashes inference, and passes the 13 numeric columns through unchanged.
Callers hand the model raw strings (see `actual_ml/smoke_test.py`) — no manual encoding anywhere
downstream.

### 5.1 Hyperparameter search, in full

Every model below shares the same preprocessing pipeline above; only the final estimator and its
hyperparameters change. Search method: `sklearn.model_selection.RandomizedSearchCV`,
`cv=StratifiedKFold(n_splits=3, shuffle=True, random_state=42)`, `scoring="accuracy"`, fit on
`KDDTrain+` only (the search itself never touches `KDDTest+`). `random_state=42` everywhere a seed
is accepted, for reproducibility.

**Binary task — search space and winner:**

| Model | Parameter grid searched | `n_iter` | Winning parameters | 3-fold CV accuracy | Search time |
|---|---|---|---|---|---|
| Decision Tree | `max_depth ∈ {8, 12, 16, 20, None}`, `min_samples_leaf ∈ {1, 2, 5, 10}` | 10 | `max_depth=None, min_samples_leaf=1` | 0.9979 | 16 s |
| Random Forest | `n_estimators ∈ {200, 300, 400, 600}`, `max_depth ∈ {None, 16, 24, 32}`, `min_samples_leaf ∈ {1, 2, 4}`, `max_features ∈ {sqrt, log2}` | 12 | `n_estimators=300, max_depth=32, min_samples_leaf=1, max_features=sqrt` | 0.9982 | 513 s |
| **XGBoost** | `n_estimators ∈ {200, 300, 500, 800}`, `max_depth ∈ {4, 6, 8, 10}`, `learning_rate ∈ {0.03, 0.05, 0.1, 0.2}`, `subsample ∈ {0.7, 0.85, 1.0}`, `colsample_bytree ∈ {0.7, 0.85, 1.0}`, `min_child_weight ∈ {1, 3, 5}` | 20 | **`n_estimators=800, max_depth=6, learning_rate=0.1, subsample=0.85, colsample_bytree=1.0, min_child_weight=3`** | **0.9983** | 183 s |

Note how tight the spread is (0.9979–0.9983) — on a random 3-fold split of `KDDTrain+` alone (no
unseen attack types involved at all), *any* of these three models is already excellent. The search
process itself can't see the generalization gap described in §6; it only shows up once the winner
is scored against the genuinely-held-out `KDDTest+` file.

**Multiclass task — search space and winner** (Decision Tree dropped here; it was never
competitive on the binary task and multiclass is the more expensive comparison):

| Model | Parameter grid searched | `n_iter` | Winning parameters | 3-fold CV accuracy | Search time |
|---|---|---|---|---|---|
| Random Forest | `n_estimators ∈ {200, 300, 400}`, `max_depth ∈ {None, 16, 24}`, `min_samples_leaf ∈ {1, 2, 4}` | 8 | `n_estimators=200, max_depth=None, min_samples_leaf=1` | 0.9980 | 458 s |
| **XGBoost** | `n_estimators ∈ {200, 300, 500}`, `max_depth ∈ {4, 6, 8}`, `learning_rate ∈ {0.05, 0.1, 0.2}` | 10 | **`n_estimators=500, max_depth=8, learning_rate=0.1`** | **0.9982** | 303 s |

These exact winning hyperparameters (`BEST_PARAMS` / `MC_BEST_PARAMS` in `train_model.py`) are what
the later two-protocol evaluation (§6) and the final deployed models are built from — the
randomized search itself only ran once, against `KDDTrain+`'s own 3-fold split; after that, the
same fixed hyperparameters were re-evaluated under the two honest protocols and refit for
deployment, rather than re-searching from scratch each time.

**Two things that were tried and rejected:**

- **Adding the 10 `dst_host_*` features** (`dst_host_count, dst_host_srv_count,
  dst_host_same_srv_rate, dst_host_diff_srv_rate, dst_host_same_src_port_rate,
  dst_host_srv_diff_host_rate, dst_host_serror_rate, dst_host_srv_serror_rate,
  dst_host_rerror_rate, dst_host_srv_rerror_rate` — also header/metadata-only, no payload needed;
  NSL-KDD computes them over the last 100 connections to the same destination host). Same XGBoost
  hyperparameters as the §5.1 winner, just fit on 26 features (16 + these 10) instead of 16. Result:
  accuracy against unseen attacks *dropped* from 83.36% to 77.80% (recall 73.46% → 63.16%,
  precision actually rose slightly to 96.70% — the model got choosier, not better). The model
  overfits to the exact host-contact patterns of the simulated attacks in training, which don't
  recur in the same shape for attack types NSL-KDD's authors held out. Confirms the project's
  original 16-feature boundary was the right one, not just a convenient one.
- **`scale_pos_weight` class balancing** — computed as the true train-set imbalance ratio,
  `neg/pos = 1.1486` (NSL-KDD's `KDDTrain+` is 67,343 normal rows vs. 58,630 attack rows), passed
  straight into the same winning XGBoost hyperparameters. Barely moved anything: accuracy 83.36% →
  83.34%, recall 73.46% → 73.43%, essentially noise-level. Class imbalance was never the
  bottleneck here — 1.15:1 isn't severe imbalance to begin with — distribution shift to unseen
  attack types is.

---

## 6. Results, honestly

Two different, equally real numbers come out of this dataset depending on how it's evaluated — and
the gap between them is the single most important thing to understand about NSL-KDD benchmarks.

NSL-KDD's test file was deliberately built to contain 17 attack *sub-types* that never appear in
the training file (`apache2`, `mscan`, `httptunnel`, `sqlattack`, …) — a built-in check on whether a
model generalizes or just memorizes. Most of the 98–99% accuracy numbers reported in NSL-KDD papers
come from *not* using that held-out structure: shuffling `KDDTrain+` and `KDDTest+` together and
splitting randomly (or cross-validating), so every attack type the evaluation sees was also in
training.

| Protocol | Accuracy | Recall | What it means |
|---|---|---|---|
| **In-distribution** — 5-fold CV, train+test combined | **99.40% ± 0.03** | **99.14% ± 0.09** | What most published NSL-KDD papers report. Every attack type scored on was also trained on. |
| **Honest** — train-only, scored on untouched `KDDTest+` | 83.36% | 73.46% | What a real deployment should expect against genuinely novel attacks. |

**What ships:** the deployed `ids_binary_model.joblib` is refit on `KDDTrain+` and `KDDTest+`
combined (148,517 rows) — the in-distribution row above is its cross-validated estimate, and the
model has now genuinely seen every attack type in the dataset, not just the training-file subset.
The honest number exists to be transparent about what that means: this project no longer has a
held-out check on *brand new, never-labelled* attack shapes, because folding `KDDTest+` into
training is what removed it.

### 6.1 All three models, both protocols (decision threshold 0.5)

| Model | CV accuracy | CV recall | Held-out accuracy | Held-out recall |
|---|---|---|---|---|
| Decision Tree | 99.34% ± 0.03 | 99.30% ± 0.09 | 80.75% | 73.05% |
| Random Forest | 99.38% ± 0.02 | 99.22% ± 0.14 | 79.72% | 68.98% |
| **XGBoost (selected)** | **99.40% ± 0.03** | 99.14% ± 0.09 | **83.36%** | **73.46%** |

Every model looks nearly identical (≥99.3%) under the in-distribution protocol; the real spread
between models only shows up under the honest one.

Multiclass namer: **XGBoost** deployed, 99.37% ± 0.05 in-distribution CV accuracy — marginally
ahead of Random Forest's 99.34% ± 0.05. Held out against unseen attack types the ranking flips by a
hair: Random Forest 77.07% vs. XGBoost 77.01%, close enough to call a tie either way.

### 6.2 Threshold, not just the model, changes the outcome

XGBoost's predicted probabilities for this data are heavily polarized toward 0 or 1, so the default
decision cutoff of 0.5 wastes a lot of separating power the model actually has. Sweeping the cutoff
directly against `KDDTest+` (train-only model) shows accuracy peaking around a threshold of
**0.006**, not 0.5:

All 26 measured points (`actual_ml/threshold_sweep.py` — also what powers the dashboard's
threshold explorer, §8.1):

| Threshold | Accuracy | Recall | Precision | FPR |
|---|---|---|---|---|
| 0.002 | 91.81% | 94.36% | 91.52% | 11.55% |
| 0.004 | 92.19% | 94.25% | 92.20% | 10.53% |
| **0.006 (peak accuracy)** | **92.26%** | 93.96% | 92.55% | 9.99% |
| 0.008 | 92.20% | 93.78% | 92.61% | 9.89% |
| 0.010 | 91.80% | 93.01% | 92.61% | 9.80% |
| 0.012 | 91.67% | 92.72% | 92.66% | 9.71% |
| 0.014 | 91.55% | 92.46% | 92.67% | 9.67% |
| 0.016 | 91.20% | 91.86% | 92.62% | 9.67% |
| 0.018 | 90.92% | 91.35% | 92.59% | 9.66% |
| 0.020 | 90.54% | 90.70% | 92.54% | 9.66% |
| 0.030 | 88.52% | 87.10% | 92.29% | 9.62% |
| 0.040 | 88.34% | 86.28% | 92.74% | 8.93% |
| 0.050 | 90.23% | 86.16% | 96.29% | 4.39% |
| 0.060 | 90.12% | 85.83% | 96.42% | 4.21% |
| 0.070 | 90.02% | 85.59% | 96.47% | 4.14% |
| 0.080 | 89.86% | 85.30% | 96.47% | 4.12% |
| 0.090 | 89.77% | 85.10% | 96.51% | 4.07% |
| 0.100 | 89.70% | 84.98% | 96.52% | 4.05% |
| 0.150 | 89.52% | 84.50% | 96.67% | 3.85% |
| 0.200 | 87.81% | 81.47% | 96.58% | 3.81% |
| 0.250 | 87.02% | 80.05% | 96.56% | 3.77% |
| 0.300 | 85.46% | 77.31% | 96.44% | 3.77% |
| 0.350 | 84.95% | 76.40% | 96.42% | 3.75% |
| 0.400 | 84.54% | 75.62% | 96.46% | 3.67% |
| 0.450 | 83.50% | 73.70% | 96.48% | 3.55% |
| 0.500 (default) | 83.36% | 73.46% | 96.47% | 3.55% |

Two distinct regimes are visible: between 0.006 and ~0.04, accuracy/recall climb as the threshold
drops but FPR jumps hard (~9–11%, because many more borderline-normal flows start crossing the
gate); between 0.05 and 0.5, FPR stays in a much calmer 3.5–4.4% band because at these higher
cutoffs only clearly-attack-shaped flows get through, at the cost of missing the more ambiguous
ones. The ~0.04→0.05 boundary is where that regime change happens.

**Why this isn't the headline:** tuning the threshold properly — on a validation split carved out
of `KDDTrain+` only, never touching `KDDTest+` — picks threshold ≈0.46, basically the default,
because the in-distribution validation split contains none of the 17 unseen attack types that make
low thresholds pay off. The lower-threshold operating point only looks good because it was selected
by checking against the exact file it's then scored on — real, reproducible, and useful to know
about, just not safe to quote as "the model's accuracy." This full curve (26 measured points,
`actual_ml/threshold_sweep.py`) now powers the dashboard's **threshold explorer** (§8.1) so anyone
operating the system can see the real tradeoff and pick an operating point deliberately, instead of
a number being picked for them.

`ml_detector.py`'s default `prob_threshold` stays at 0.5. It can be changed from the dashboard
(§8.1) or fixed with `--ml-threshold` on `main.py`.

---

## 7. Alerts & threshold tuning

**File:** `alerts/logger.py` — the shared alert format, and turning labelled lab runs into
thresholds.

Both detectors write the same row shape to `logs/alerts.csv`:
`timestamp, source_ip, attack_type, detector, observed_value, threshold, window_sec`
(`detector` is `"rule"` or `"ml"`). `AlertLogger` is a thread-safe CSV appender with its own
cooldown and a guard that refuses to append rows under a different header than the file already
has, rather than silently corrupting it — which is exactly why §4.3's new `corroborated` flag was
kept in-memory only, instead of becoming a new CSV column that would break every existing
`alerts.csv` file on the next append.

**Tuning workflow:**

1. Run `main.py` with `--record-metrics` through known traffic (normal browsing, an nmap scan, a
   `hping3` SYN flood, an ICMP flood), and hand-write a `labels.csv` marking the start/end/type/source
   of each run.
2. `python alerts/logger.py tune --labels logs/labels.csv` — finds the highest value normal traffic
   ever reached, the 5th-percentile low end of each attack (so one slow window doesn't set the
   bar), proposes a threshold between them (never below a safety floor), and writes
   `logs/thresholds.json`, tied to the window length it was tuned for.
3. `python alerts/logger.py evaluate --labels logs/labels.csv` — checks the resulting alert log
   against the same labels by time overlap (not by row-counting, since the cooldown means a flood
   is one alert, not one per packet): detected / missed per label, false alarms, median detection
   delay.

This is the same evaluate path the dashboard's **Evaluation** panel renders.

---

## 8. Dashboard

**Files:** `dashboard/app.py`, `dashboard/services.py` — Flask, no login.

The app is almost entirely a read path: `services.py` is explicitly "parsing and aggregation as pure
functions," and of its two `POST` routes (the other sets the ML threshold, §8.1), `/api/alerts/clear` doesn't touch `alerts.csv` —
it writes a "hide alerts before this time" marker next to the log, guarded by a custom header so a
cross-site page can't trigger it without a CORS preflight. Every response carries a locked-down CSP
(`default-src 'none'`, same-origin scripts/styles only), and `Chart.js` ships vendored in
`dashboard/static/vendor/` so the page needs no internet access.

**Caching, exactly:** every read-heavy endpoint (`model_comparison()`, `threshold_sweep()`,
`evaluation()`, …) goes through `services.cached(name, paths, compute)`. It stat()s every input
path, builds a signature of `(path, mtime_ns, size)` tuples, and only re-runs `compute()` when that
signature changes from the last call — otherwise it returns the previous result straight from an
in-memory dict, no disk I/O. This means the dashboard notices a retrained model or a re-run
threshold sweep (new `model_comparison.json` / `threshold_sweep.json`) on the very next poll,
without needing a restart, while avoiding re-parsing unchanged files every `refresh_seconds`.

| Panel | Shows |
|---|---|
| Overview | live/stale status, KPI cards, stacked alert timeline, top sources, rule-vs-ML agreement |
| Alerts | filterable/sortable table, detail drawer per alert, CSV export of the current filter |
| **Models** | model comparison (both evaluation protocols), **threshold explorer** (new, §8.1), full results table |
| Evaluation | detected/missed per label, tuning strip-plots with the threshold line |

Severity is calculated by the detection engine (`alerts.logger.compute_severity` / `ml_severity`) and
stored in the `severity` column of alerts.csv; the dashboard only displays it. Score = the larger of
volume (observed ÷ threshold) and speed (observed per second over the time the events took, ÷ the rate the
threshold implies). **Low** <5×, **Medium** <25×, **High** <100×, **Critical** ≥100×. ML alerts are rated from the
model's confidence above its decision threshold (Low/Medium/High, never Critical). Rows from older logs without
the column fall back to observed ÷ threshold, or "Unrated". Old alert files are migrated automatically.

```bash
python -m dashboard.app --demo          # sample data, no real logs touched
python -m dashboard.app                 # reads logs/ for real
```

### 8.1 Threshold explorer (new)

A new card on the Models page lets anyone looking at the dashboard interactively see the real
accuracy/precision/recall/false-positive-rate at any of the 26 measured threshold points from
`actual_ml/threshold_sweep.py` (§6.2) — a slider snapped to those exact points, never interpolated
or invented. `GET /api/threshold-sweep` (new route, read-only, backed by
`dashboard/data/threshold_sweep.json`) serves the data; `dashboard/static/js/models.js`'s
`thresholdExplorer()` renders it.

Dragging the slider only previews. **Apply to detector** (`POST /api/ml-threshold`, guarded by a
custom header) saves the value to `logs/ml_threshold.json`, and a running `main.py` re-reads it for
the next finished flow, with no restart. **Reset** restores 0.5. A detector started with
`--ml-threshold` keeps that fixed value and ignores the file.

The Models page's headline KPI was also changed from the honest held-out accuracy to the
cross-validated, in-distribution accuracy (99.40%) — not because the honest number is wrong, but
because it's the *other* question (§6): "how good is this model" (in-distribution, matches the
literature) vs. "how will it do against something it's truly never seen" (held-out). Both numbers
are shown — the KPI caption states the held-out figure right underneath, and the accuracy bar chart
further down plots both side by side labelled "Validation" / "Test" — but the big number a reader
sees first is now the in-distribution one.

---

## 9. Lab tooling

**Files:** `lab/`, `demo.sh` — generating traffic to test against, safely.

`lab/SETUP.md` walks building an isolated VirtualBox host-only network (no internet, no real
network) with a Kali VM, specifically so the capture layer has realistic attack traffic to
*observe* — the guide is explicit that the capture code itself never sends anything.

`lab/simulate_attack.py` is the one place in the repo that does send packets, and it is boxed in
hard: `check_target()` requires the destination to be loopback or an RFC1918 private address
(raises `SystemExit` otherwise — refuses anything else outright), every attack has a hard
`MAX_PACKETS = 2000` cap enforced regardless of what `--count` asks for, and it needs root
(raw-packet sending). Its three attacks, with their exact defaults:

| Attack | Default packet count | Default rate | What it sends |
|---|---|---|---|
| `portscan` | 60 | 30 pkt/s | TCP SYN to 60 sequential destination ports starting at 1000, one random source port reused across the scan |
| `synflood` | 400 | 200 pkt/s | TCP SYN to port 80, random source port per packet |
| `icmpflood` | 200 | 100 pkt/s | ICMP echo request (type 8) |

`--attack all` (the default) runs all three back to back with a `--gap 12` second pause between
them (longer than the rule engine's default 10s window, so each attack's window has fully reset
before the next one starts). `demo.sh` wires it end-to-end for a self-contained demo
(`./demo.sh attack`): simulate → live-sniff loopback → rules → `alerts.csv` → dashboard.

---

## 10. Testing

**Files:** `tests/`, `pytest.ini` — 55 tests, no root required.

Everything in `tests/` runs against synthetic packets (`tests/helpers.py` builds minimal
`PacketRecord`s) or offline pcaps — nothing needs capture privileges. ML tests
(`test_ml_detector.py`) exercise the real trained model where possible — asserting a 400-packet SYN
flood and a 200-packet ping flood both get flagged, and that 40 clean HTTP sessions raise nothing,
end to end through `MLDetector` — and stub the model's prediction methods where determinism
requires it (the new corroboration test, §4.3). Tests needing the ML stack `pytest.importorskip`
`sklearn`/`xgboost` rather than failing where they aren't installed.

Current status: 54/55 pass in this environment; the one failure (`test_sniffer.py`, a live-capture
test) is an environment gap — no Npcap/WinPcap driver installed here — unrelated to any of the
changes in this document.

---

## 11. Limitations

- **1999-era attack traffic.** NSL-KDD's patterns predate modern TLS-everywhere, cloud, and
  container networking; a model trained on it will misjudge attacks shaped very differently from
  its training era, and may flag unusual-but-benign modern traffic.
- **ML alerts lag.** A flow is only scored once it closes (RST, FIN/FIN, or a 30s idle timeout), so
  the ML detector is always somewhat behind the rule engine, which scores every packet immediately.
- **Header-only features, by design.** No payload inspection means no visibility into R2L/U2R-style
  attacks that live in packet content rather than connection shape — §5's feature set trades that
  away specifically to stay computable in real time. It also means the rule engine's per-source
  window signal (§4.3) can corroborate the ML model live, but can never be *trained into* it, since
  NSL-KDD has no source-IP or cross-row-timestamp columns to compute that signal from.
- **The combined-data model has no unseen-attack check left** (§6) — a deliberate trade for a
  stronger in-distribution model, not a free upgrade.
- **Severity is cosmetic.** The dashboard's High/Medium/Low badge is observed÷threshold for display
  only; it never feeds back into detection.
- **The threshold figures are not live measurements.** They come from a train-only copy of the model
  scored on KDDTest+. The live detector also drops flows its multiclass model calls "normal" below
  0.9 probability (unless a rule corroborates them), so lowering the threshold has less effect live.

---

## 12. What could genuinely push accuracy further

In priority order, given the constraints above:

1. **A modern dataset** (CICIDS2017, CSE-CIC-IDS2018, UNSW-NB15) — the biggest lever, since it
   attacks the 1999-era-traffic root cause directly rather than squeezing the same data harder.
2. **Collect real lab traffic** with `lab/simulate_attack.py` / `lab/record_session.py`, label it,
   and fold it into training — diversifies beyond NSL-KDD's narrow simulated attack set, and (unlike
   NSL-KDD) would have real source IPs and timestamps, so the rule-engine's window features *could*
   finally be trained into a model rather than only fused at decision time.
3. **An anomaly-detection model** (train on normal traffic only, flag deviations) alongside the
   classifier — structurally suited to catching attack types never seen before, since it doesn't
   need labeled examples of them. Tradeoff: more false positives on weird-but-benign traffic.
4. Further hyperparameter/architecture tuning on the existing feature set — already explored
   thoroughly (§5); expect marginal returns only.

---

## File map

```
capture/          packet_record.py · sniffer.py · flow_tracker.py · kdd_features.py
rules.py          threshold detector
ml_detector.py    binary + multiclass model runner, rule-engine corroboration hook
actual_ml/        train_model.py · threshold_sweep.py · models/*.joblib · model_meta.json · smoke_test.py
alerts/logger.py  alert log, tuning, evaluation
main.py           CLI entry: pcap/live -> rule+ML (+corroboration) -> alerts.csv
dashboard/        app.py · services.py · templates/ · static/ (threshold explorer in js/models.js)
lab/              SETUP.md · simulate_attack.py · record_session.py
tests/            55 tests, synthetic packets + real offline pcaps
docs/             interfaces.md (field/stat/feature/alert reference) · PROJECT_DETAILS.md (this file)
```
