# ML Module – Network IDS (NSL-KDD)

Contents: `train_model.py` (full pipeline: load NSL-KDD, hyperparameter-search DecisionTree/RandomForest/XGBoost
for both the binary and multiclass tasks, refit the winner, save it), `threshold_sweep.py` (measures the
accuracy/precision/recall/FPR tradeoff across decision thresholds for the dashboard's threshold explorer),
`models/` (saved `.joblib` + `model_meta.json`), `reports/metrics.json` (full metrics for every model tried).

## Run
1. Download NSL-KDD `KDDTrain+.txt` and `KDDTest+.txt` into `data/` (not committed to Git; e.g. https://github.com/defcom17/NSL_KDD).
2. `pip install -r requirements-ml.txt`
3. `python actual_ml/train_model.py` (~15-25 min: 5-fold CV over 3 models x 2 tasks x 2 protocols on up to 148k rows).
4. `python actual_ml/threshold_sweep.py` (~10s: writes `reports/threshold_sweep.json` and a copy to
   `dashboard/data/threshold_sweep.json` for the dashboard's Models page).

## Design decision
The model uses only **16 live-computable features** (protocol_type, service, flag, duration, src/dst_bytes, land, plus 2-second window features: count, srv_count, serror/rerror rates, same/diff_srv_rate, srv_diff_host_rate), so Scapy can feed it in real time. A 41-feature model is trained only as an offline reference.

## Two honest numbers, not one

NSL-KDD's `KDDTest+` was deliberately built with 17 attack sub-types absent from `KDDTrain+` (e.g. `apache2`,
`mscan`, `httptunnel`, `sqlattack`), specifically so a model can't just memorize the training distribution.
Most of the 98–99% accuracy numbers reported in NSL-KDD papers come from *not* using that held-out structure —
shuffling `KDDTrain+`/`KDDTest+` together and splitting randomly instead. Both protocols are measured here,
because they answer different questions:

| Protocol | Accuracy | Recall | What it means |
|---|---|---|---|
| **In-distribution** — 5-fold CV, train+test combined | **99.40% ± 0.03** | **99.14% ± 0.09** | What most published NSL-KDD papers report. Every attack type scored on was also trained on. |
| **Honest** — train-only, scored on untouched `KDDTest+` | 83.36% | 73.46% | What a real deployment should expect against genuinely novel attacks. |

The deployed `ids_binary_model.joblib` is refit on `KDDTrain+` + `KDDTest+` combined (148,517 rows) — the
in-distribution row above is its cross-validated estimate. That also means it has now seen every attack type
in the dataset, so there is no longer a held-out check against brand-new, never-labelled attack shapes.

### All three models, both protocols (decision threshold 0.5)
| Model | CV accuracy | CV recall | Held-out accuracy | Held-out recall |
|---|---|---|---|---|
| Decision Tree | 99.34% ± 0.03 | 99.30% ± 0.09 | 80.75% | 73.05% |
| Random Forest | 99.38% ± 0.02 | 99.22% ± 0.14 | 79.72% | 68.98% |
| **XGBoost (selected)** | **99.40% ± 0.03** | 99.14% ± 0.09 | **83.36%** | **73.46%** |

Final XGBoost (`n_estimators=800, max_depth=6, learning_rate=0.1, subsample=0.85, min_child_weight=3,
colsample_bytree=1.0`), held-out protocol: Precision 0.965, F1 0.834, FPR 0.036, AUC 0.967
(TP 9427 / FP 345 / TN 9366 / FN 3406 on 22,544 test rows).

Two things that were tried and **rejected**: adding the 10 `dst_host_*` features (also header/metadata-only)
*hurt* held-out accuracy (77.8% vs 83.4%) — they overfit to the exact host-contact shape of the training
attacks; and `scale_pos_weight` class balancing changed almost nothing (classes are already near-even,
1.15:1 — imbalance was never the bottleneck, distribution shift to unseen attacks is).

Multiclass (normal/DoS/Probe/R2L/U2R): XGBoost deployed, 99.37% ± 0.05 in-distribution CV accuracy
(Random Forest close behind at 99.34% ± 0.05). Held out against unseen attacks the ranking flips by a hair —
Random Forest 77.07% vs XGBoost 77.01% — close enough to call a tie.

### A note on the decision threshold
XGBoost's probabilities here are heavily polarized toward 0/1, so sweeping the threshold against `KDDTest+`
directly shows accuracy peaking near 92% (recall ~94%) around threshold 0.006, not at the default 0.5. That
number is real but shouldn't be trusted as "the model's accuracy": tuning the threshold properly, on a
validation split carved out of `KDDTrain+` only, picks ≈0.46 (basically the default) — the low-threshold
win only appears when the threshold is chosen by checking against the exact file it's then scored on, which
is a subtle form of fitting to the test set. `ml_detector.py`'s default `prob_threshold=0.5` is left as-is;
`--ml-threshold` makes it tunable per deployment if an operator wants to trade precision for recall.

## Using the model in `detection/ml_detector.py`
```python
import joblib, json, pandas as pd
model = joblib.load("ml/models/ids_binary_model.joblib")
meta  = json.load(open("ml/models/model_meta.json"))
row = pd.DataFrame([flow_dict])[meta["features"]]   # 16 raw features, no manual scaling/encoding
is_attack = int(model.predict(row)[0]); p = model.predict_proba(row)[0, 1]
```
Unseen `service` values are handled (one-hot `handle_unknown="ignore"`). Use `service="other"` if a port isn't mapped.
