"""Measure the binary model's accuracy/precision/recall/FPR across decision
thresholds, trained on KDDTrain+ only and scored against the untouched
KDDTest+ file (the honest, held-out-unseen-attacks protocol -- see
actual_ml/README.md's "Two honest numbers" section).

The deployed ids_binary_model.joblib is refit on KDDTrain+ and KDDTest+
combined (see train_model.py), so it has no file left to sweep a threshold
against honestly. This script trains a separate, train-only copy of the same
model (same hyperparameters) purely to measure this tradeoff.

    python actual_ml/threshold_sweep.py

Writes actual_ml/reports/threshold_sweep.json and a copy to
dashboard/data/threshold_sweep.json for the dashboard's threshold explorer.
"""
from __future__ import annotations

import json
import os

import numpy as np
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                              precision_score, recall_score)

from train_model import BEST_PARAMS, FEATURES, load, make_pipeline, new_clf

HERE = os.path.dirname(os.path.abspath(__file__))
REPORT_DIR = os.path.join(HERE, "reports")
DASHBOARD_DATA_DIR = os.path.join(HERE, "..", "dashboard", "data")

THRESHOLDS = sorted({round(t, 4) for t in
                     list(np.arange(0.002, 0.02, 0.002)) +
                     list(np.arange(0.02, 0.1, 0.01)) +
                     list(np.arange(0.1, 0.55, 0.05))})


def main():
    train, test = load("KDDTrain+.txt"), load("KDDTest+.txt")
    Xtr, ytr = train[FEATURES], train["binary"]
    Xte, yte = test[FEATURES], test["binary"]

    pipe = make_pipeline(new_clf("XGBoost", BEST_PARAMS["XGBoost"]))
    pipe.fit(Xtr, ytr)
    prob = pipe.predict_proba(Xte)[:, 1]

    points = []
    for thr in THRESHOLDS:
        pred = (prob >= thr).astype(int)
        tn, fp, fn, tp = confusion_matrix(yte, pred).ravel()
        points.append({
            "threshold": float(thr),
            "accuracy": accuracy_score(yte, pred),
            "precision": precision_score(yte, pred, zero_division=0),
            "recall": recall_score(yte, pred),
            "f1": f1_score(yte, pred),
            "fpr": fp / (fp + tn),
        })

    out = {
        "model": "XGBoost",
        "protocol": "held_out_unseen_attacks",
        "note": ("Trained on KDDTrain+ only, swept against the untouched KDDTest+ file "
                 "(17 attack types absent from training). The deployed model is a "
                 "different fit (combined train+test data) with no remaining file to "
                 "sweep this honestly, so this is a separate, train-only copy of the "
                 "same model/hyperparameters, measured only for this tradeoff curve."),
        "default_threshold": 0.5,
        "points": points,
    }
    os.makedirs(REPORT_DIR, exist_ok=True)
    with open(os.path.join(REPORT_DIR, "threshold_sweep.json"), "w") as fh:
        json.dump(out, fh, indent=2)
    os.makedirs(DASHBOARD_DATA_DIR, exist_ok=True)
    with open(os.path.join(DASHBOARD_DATA_DIR, "threshold_sweep.json"), "w") as fh:
        json.dump(out, fh, indent=2)
    print(f"Wrote {len(points)} threshold points to reports/ and dashboard/data/")


if __name__ == "__main__":
    main()
