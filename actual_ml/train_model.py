"""Retrain the NSL-KDD binary + multiclass IDS models, using the same 16
live-computable features ml_detector.py expects.

    python actual_ml/train_model.py

Two evaluation protocols are reported, because they answer different questions
(see actual_ml/README.md "Two honest numbers" section for the full explanation):

  1. "cv_in_distribution": 5-fold stratified cross-validation on KDDTrain+ and
     KDDTest+ COMBINED and shuffled together. This is the protocol most published
     NSL-KDD papers use, and it is what the deployed model is finally refit on
     (more data, including the attack types that only appear in KDDTest+).
  2. "held_out_unseen_attacks": trained on KDDTrain+ only, evaluated on the
     untouched KDDTest+ file, which the dataset's authors deliberately filled
     with attack *types* absent from training. This is the honest measure of
     how the model handles genuinely novel attacks, and it is the number that
     matters for a real deployment's expectations.

Writes models/*.joblib, models/model_meta.json and reports/metrics.json.
"""
from __future__ import annotations

import json
import os
import time

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, f1_score, fbeta_score,
                              precision_score, recall_score, roc_auc_score,
                              confusion_matrix)
from sklearn.model_selection import RandomizedSearchCV, StratifiedKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(HERE, "data")
MODEL_DIR = os.path.join(HERE, "models")
REPORT_DIR = os.path.join(HERE, "reports")
RANDOM_STATE = 42

COLS = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate", "label", "difficulty",
]

FEATURES = [
    "protocol_type", "service", "flag", "duration", "src_bytes", "dst_bytes", "land",
    "count", "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate",
    "srv_rerror_rate", "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate",
]
CATEGORICAL = ["protocol_type", "service", "flag"]
NUMERIC = [c for c in FEATURES if c not in CATEGORICAL]

ATTACK_MAP = {
    "normal": "normal",
    "back": "DoS", "land": "DoS", "neptune": "DoS", "pod": "DoS", "smurf": "DoS",
    "teardrop": "DoS", "apache2": "DoS", "udpstorm": "DoS", "processtable": "DoS",
    "mailbomb": "DoS", "worm": "DoS",
    "ipsweep": "Probe", "nmap": "Probe", "portsweep": "Probe", "satan": "Probe",
    "mscan": "Probe", "saint": "Probe",
    "ftp_write": "R2L", "guess_passwd": "R2L", "imap": "R2L", "multihop": "R2L",
    "phf": "R2L", "spy": "R2L", "warezclient": "R2L", "warezmaster": "R2L",
    "sendmail": "R2L", "named": "R2L", "snmpgetattack": "R2L", "snmpguess": "R2L",
    "xlock": "R2L", "xsnoop": "R2L", "httptunnel": "R2L",
    "buffer_overflow": "U2R", "loadmodule": "U2R", "perl": "U2R", "rootkit": "U2R",
    "ps": "U2R", "sqlattack": "U2R", "xterm": "U2R",
}
MULTICLASS_LABELS = ["normal", "DoS", "Probe", "R2L", "U2R"]

BEST_PARAMS = {
    "DecisionTree": {"max_depth": None, "min_samples_leaf": 1},
    "RandomForest": {"n_estimators": 300, "max_depth": 32, "min_samples_leaf": 1,
                      "max_features": "sqrt"},
    "XGBoost": {"n_estimators": 800, "max_depth": 6, "learning_rate": 0.1,
                "subsample": 0.85, "min_child_weight": 3, "colsample_bytree": 1.0},
}
MC_BEST_PARAMS = {
    "RandomForest": {"n_estimators": 200, "max_depth": None, "min_samples_leaf": 1},
    "XGBoost": {"n_estimators": 500, "max_depth": 8, "learning_rate": 0.1},
}


def load(name: str) -> pd.DataFrame:
    df = pd.read_csv(os.path.join(DATA_DIR, name), header=None, names=COLS)
    df["category"] = df["label"].map(ATTACK_MAP)
    df["binary"] = (df["category"] != "normal").astype(int)
    return df


def make_pipeline(clf) -> Pipeline:
    pre = ColumnTransformer([
        ("cat", OneHotEncoder(handle_unknown="ignore"), CATEGORICAL),
    ], remainder="passthrough")
    return Pipeline([("pre", pre), ("clf", clf)])


def new_clf(name: str, params: dict):
    if name == "DecisionTree":
        return DecisionTreeClassifier(random_state=RANDOM_STATE, **params)
    if name == "RandomForest":
        return RandomForestClassifier(random_state=RANDOM_STATE, n_jobs=-1, **params)
    return XGBClassifier(random_state=RANDOM_STATE, eval_metric="logloss",
                          tree_method="hist", **params)


def binary_metrics(y_true, y_pred, y_prob) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    return {
        "Accuracy": accuracy_score(y_true, y_pred),
        "Precision": precision_score(y_true, y_pred),
        "Recall": recall_score(y_true, y_pred),
        "F1": f1_score(y_true, y_pred),
        "F2": fbeta_score(y_true, y_pred, beta=2),
        "FPR": fp / (fp + tn),
        "TP": int(tp), "FP": int(fp), "TN": int(tn), "FN": int(fn),
        "ROC_AUC": roc_auc_score(y_true, y_prob),
    }


def cv_binary(name, X, y, n_splits=5):
    cv = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=RANDOM_STATE)
    rows = []
    for fold, (tr_idx, te_idx) in enumerate(cv.split(X, y)):
        pipe = make_pipeline(new_clf(name, BEST_PARAMS[name]))
        pipe.fit(X.iloc[tr_idx], y.iloc[tr_idx])
        prob = pipe.predict_proba(X.iloc[te_idx])[:, 1]
        pred = (prob >= 0.5).astype(int)
        rows.append(binary_metrics(y.iloc[te_idx], pred, prob))
    mean = {k: float(np.mean([r[k] for r in rows])) for k in rows[0] if k not in ("TP", "FP", "TN", "FN")}
    std = {k: float(np.std([r[k] for r in rows])) for k in rows[0] if k not in ("TP", "FP", "TN", "FN")}
    return mean, std, rows


def cv_multiclass(name, X, y_idx, n_splits=5):
    cv = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=RANDOM_STATE)
    accs = []
    for tr_idx, te_idx in cv.split(X, y_idx):
        pipe = make_pipeline(new_clf(name, MC_BEST_PARAMS[name]))
        pipe.fit(X.iloc[tr_idx], y_idx.iloc[tr_idx])
        pred = pipe.predict(X.iloc[te_idx])
        accs.append(accuracy_score(y_idx.iloc[te_idx], pred))
    return float(np.mean(accs)), float(np.std(accs))


def main():
    os.makedirs(REPORT_DIR, exist_ok=True)
    os.makedirs(MODEL_DIR, exist_ok=True)
    train = load("KDDTrain+.txt")
    test = load("KDDTest+.txt")
    combined = pd.concat([train, test], ignore_index=True)
    Xc, yc = combined[FEATURES], combined["binary"]
    Xtr, ytr = train[FEATURES], train["binary"]
    Xte, yte = test[FEATURES], test["binary"]

    print("=== Protocol 1: 5-fold CV on KDDTrain+ and KDDTest+ combined (in-distribution) ===")
    cv_results = {}
    for name in ("DecisionTree", "RandomForest", "XGBoost"):
        t0 = time.time()
        mean, std, _ = cv_binary(name, Xc, yc)
        cv_results[name] = {"mean": mean, "std": std}
        print(f"  {name}: acc={mean['Accuracy']:.4f}+-{std['Accuracy']:.4f} "
              f"recall={mean['Recall']:.4f}+-{std['Recall']:.4f} "
              f"f1={mean['F1']:.4f} auc={mean['ROC_AUC']:.4f} ({time.time()-t0:.0f}s)")
    best_name = max(cv_results, key=lambda n: cv_results[n]["mean"]["Accuracy"])
    print(f"Best (in-distribution CV): {best_name} "
          f"acc={cv_results[best_name]['mean']['Accuracy']:.4f}")

    print("\n=== Protocol 2: train on KDDTrain+ only, evaluate on untouched KDDTest+"
          " (honest novel-attack generalization) ===")
    held_out_results = {}
    for name in ("DecisionTree", "RandomForest", "XGBoost"):
        pipe = make_pipeline(new_clf(name, BEST_PARAMS[name]))
        pipe.fit(Xtr, ytr)
        prob = pipe.predict_proba(Xte)[:, 1]
        pred = (prob >= 0.5).astype(int)
        m = binary_metrics(yte, pred, prob)
        held_out_results[name] = m
        print(f"  {name}: acc={m['Accuracy']:.4f} recall={m['Recall']:.4f} "
              f"f1={m['F1']:.4f} auc={m['ROC_AUC']:.4f}")

    print(f"\nDeploying {best_name}: refitting on KDDTrain+ + KDDTest+ combined "
          f"({len(Xc)} rows) for production.")
    final_binary = make_pipeline(new_clf(best_name, BEST_PARAMS[best_name]))
    final_binary.fit(Xc, yc)

    print("\n=== Multiclass: same two protocols ===")
    ytr_mc, yte_mc, yc_mc = train["category"], test["category"], combined["category"]
    mc_cv_results = {}
    for name in ("RandomForest", "XGBoost"):
        if name == "XGBoost":
            acc, std = cv_multiclass(name, Xc, yc_mc.map(MULTICLASS_LABELS.index))
        else:
            acc, std = cv_multiclass(name, Xc, yc_mc)
        mc_cv_results[name] = {"mean_accuracy": acc, "std": std}
        print(f"  {name} in-distribution CV acc={acc:.4f}+-{std:.4f}")
    best_mc_name = max(mc_cv_results, key=lambda n: mc_cv_results[n]["mean_accuracy"])

    mc_held_out = {}
    for name in ("RandomForest", "XGBoost"):
        clf = new_clf(name, MC_BEST_PARAMS[name])
        pipe = make_pipeline(clf)
        if name == "XGBoost":
            pipe.fit(Xtr, ytr_mc.map(MULTICLASS_LABELS.index))
            pred = pd.Series(pipe.predict(Xte)).map(lambda i: MULTICLASS_LABELS[int(i)])
        else:
            pipe.fit(Xtr, ytr_mc)
            pred = pipe.predict(Xte)
        mc_held_out[name] = float(accuracy_score(yte_mc, pred))
        print(f"  {name} held-out (train-only -> KDDTest+) acc={mc_held_out[name]:.4f}")

    print(f"\nDeploying multiclass {best_mc_name}: refitting on combined data.")
    if best_mc_name == "XGBoost":
        final_multiclass = make_pipeline(new_clf("XGBoost", MC_BEST_PARAMS["XGBoost"]))
        final_multiclass.fit(Xc, yc_mc.map(MULTICLASS_LABELS.index))
    else:
        final_multiclass = make_pipeline(new_clf("RandomForest", MC_BEST_PARAMS["RandomForest"]))
        final_multiclass.fit(Xc, yc_mc)

    import joblib
    joblib.dump(final_binary, os.path.join(MODEL_DIR, "ids_binary_model.joblib"))
    joblib.dump(final_multiclass, os.path.join(MODEL_DIR, "ids_multiclass_model.joblib"))

    meta = {
        "model": best_name,
        "task": "binary (0=normal, 1=attack)",
        "dataset": "NSL-KDD (KDDTrain+ and KDDTest+, combined for deployment)",
        "features": FEATURES,
        "categorical_features": CATEGORICAL,
        "numeric_features": NUMERIC,
        "allowed_protocol_type": sorted(combined["protocol_type"].unique().tolist()),
        "allowed_flag": sorted(combined["flag"].unique().tolist()),
        "allowed_service": sorted(combined["service"].unique().tolist()),
        "multiclass_model": best_mc_name,
        "multiclass_labels": MULTICLASS_LABELS,
        "evaluation_note": (
            "Two protocols are reported. 'cv_in_distribution' is 5-fold CV on "
            "KDDTrain+/KDDTest+ shuffled together (what most published NSL-KDD "
            "papers report, and what the deployed model is refit on). "
            "'held_out_unseen_attacks' trains on KDDTrain+ only and tests on the "
            "untouched KDDTest+ file, which deliberately contains attack types "
            "absent from training -- the honest estimate of performance against "
            "genuinely novel attacks. See actual_ml/README.md."
        ),
        "test_metrics": cv_results[best_name]["mean"],
        "test_metrics_std": cv_results[best_name]["std"],
        "held_out_unseen_attacks_metrics": held_out_results[best_name],
        "multiclass_test_accuracy": mc_cv_results[best_mc_name]["mean_accuracy"],
        "multiclass_held_out_unseen_attacks_accuracy": mc_held_out[best_mc_name],
        "model_search_results_cv_in_distribution": cv_results,
        "model_search_results_held_out_unseen_attacks": held_out_results,
        "multiclass_search_results_cv_in_distribution": mc_cv_results,
        "multiclass_search_results_held_out_unseen_attacks": mc_held_out,
        "sklearn_version": __import__("sklearn").__version__,
        "random_state": RANDOM_STATE,
    }
    with open(os.path.join(MODEL_DIR, "model_meta.json"), "w") as fh:
        json.dump(meta, fh, indent=2)
    with open(os.path.join(REPORT_DIR, "metrics.json"), "w") as fh:
        json.dump(meta, fh, indent=2)
    print("\nSaved models/ and reports/metrics.json")


if __name__ == "__main__":
    main()
