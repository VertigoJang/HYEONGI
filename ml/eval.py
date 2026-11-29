#!/usr/bin/env python3
"""Evaluate a trained model on HELD-OUT flows and pick an operating threshold.

This step exists for ONE reason: false positives. Run it on benign captures the
model did NOT see during training to measure the real over-flagging rate, and to
choose the --threshold that keeps that rate under a target you set.

  python3 -m ml.eval --model model.joblib \
      --data holdout_benign.csv --data holdout_attack.csv --target-fpr 0.01

A held-out benign capture (normal traffic from a *different* session than the
one you trained on) is the honest test of over-flagging. Attack held-out is
optional but lets the tool report how many attacks survive at each threshold.

The rates are counted on the rows a live detector acts on: not the flows this
host started (`dir` out), and, where the dataset says which part of a connection
a row is (`part`, rc46), only the rows in which a connection starts.

--record FILE keeps the result as JSON: the model and every data file with its
sha256, the row counts, the table and the threshold found. A model trained since
rc49 says which files it was trained on; a data file among them is reported,
because its flows are not held out.
"""
import argparse
import os
import numpy as np
import pandas as pd
import joblib
from hyeongi.features import FEATURES
from ml import record


def load(model_path):
    d = joblib.load(model_path)
    return d["clf"], d.get("features", FEATURES)


def starts(df):
    """Rows in which a connection starts: the ones a live detector judges. Rows
    without a part (datasets made before rc46, or with --no-replay) count."""
    if "part" not in df.columns:
        return np.ones(len(df), bool)
    return df["part"].fillna("").astype(str).isin(["start", ""]).values


def acted_on(df):
    """Rows a live detector acts on: a connection starts in the row, and this
    host did not start it."""
    act = starts(df)
    if "dir" in df.columns:
        act = act & (df["dir"].fillna("").astype(str) != "out").values
    return act


def attack_proba(clf, X):
    classes = list(clf.classes_)
    if 1 in classes:
        return clf.predict_proba(X)[:, classes.index(1)]
    return clf.predict(X).astype(float)


def row(t, p, y, n0, n1):
    pred = (p >= t).astype(int)
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fpr = fp / n0 if n0 else 0.0
    tpr = tp / n1 if n1 else 0.0
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    return fp, tp, fpr, tpr, prec


def by_net(df, p, y, t, col="net", title="by network"):
    """FPR / TPR per value of `col` (network tag, or direction): shows whether
    over-flagging comes from one network (e.g. a campus Wi-Fi), or from flows a
    detector never acts on (outbound), rather than from the model everywhere."""
    nets = (df[col].fillna("").astype(str).replace("", "unknown").values if col in df.columns
            else np.array(["unknown"] * len(df)))
    print(f"\n  {title} at threshold {t:.2f}")
    print("  net                    benign   FP      FPR    attack   TP      TPR")
    print("  ---------------------  -------  ------  -----  -------  ------  ------")
    for net in sorted(set(nets), key=lambda n: -(nets == n).sum()):
        m = nets == net
        n0, n1 = int(((y == 0) & m).sum()), int(((y == 1) & m).sum())
        fp = int(((p >= t) & (y == 0) & m).sum())
        tp = int(((p >= t) & (y == 1) & m).sum())
        fpr = f"{fp / n0:6.2%}" if n0 else "     -"
        tpr = f"{tp / n1:6.2%}" if n1 else "     -"
        print(f"  {net[:21]:<21}  {n0:>7}  {fp:>6}  {fpr}  {n1:>7}  {tp:>6}  {tpr}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="model.joblib")
    ap.add_argument("--data", action="append", required=True,
                    help="held-out labelled CSV (repeatable)")
    ap.add_argument("--target-fpr", type=float, default=0.01,
                    help="max tolerated false-positive rate (default 1%%)")
    ap.add_argument("--grid", type=int, default=50,
                    help="threshold-sweep resolution for the recommendation")
    ap.add_argument("--by-net", action="store_true",
                    help="also break FPR / TPR down by the `net` column at --threshold")
    ap.add_argument("--by-source", action="store_true",
                    help="also break FPR / TPR down by the input file a row came from (`source`, rc51)")
    ap.add_argument("--by-dir", action="store_true",
                    help="also break FPR / TPR down by direction (in = the flows a detector acts on)")
    ap.add_argument("--threshold", type=float, default=0.90,
                    help="operating threshold for --by-net (default 0.90, the config default)")
    ap.add_argument("--record", metavar="FILE", default=None,
                    help="keep this result as JSON (model, data files with sha256, counts, table)")
    a = ap.parse_args()

    model = joblib.load(a.model)
    clf, feats, trained = model["clf"], model.get("features", FEATURES), model.get("record")
    frames = [pd.read_csv(d) for d in a.data]
    rec = record.header("eval", a)
    rec["model"] = {"path": os.path.abspath(a.model), "sha256": record.sha256(a.model), "trained": trained}
    rec["data"] = [record.describe(d, f, [c for c in feats if c in f.columns]) for d, f in zip(a.data, frames)]
    used = {x["sha256"] for x in (trained or {}).get("data", [])}
    rec["also_trained_on"] = [x["path"] for x in rec["data"] if x["sha256"] in used]
    for path in rec["also_trained_on"]:
        print(f"[!] {path} is one of the files this model was trained on: its flows are not held out")
    if trained is None:
        print("[i] this model has no training record (trained before rc49): it cannot be told "
              "whether these files were used to train it")
    df_all = pd.concat(frames, ignore_index=True)
    p_all = attack_proba(clf, df_all[feats].fillna(0.0).values)
    y_all = df_all["label"].astype(int).values
    # flows this host started are never acted on (the source is this host), and of a
    # connection only the row in which it starts is judged: the FPR and the threshold
    # are counted on those rows only
    act = acted_on(df_all)
    own = (df_all["dir"].fillna("").astype(str) == "out").values if "dir" in df_all.columns \
        else np.zeros(len(df_all), bool)
    df, p, y = df_all[act], p_all[act], y_all[act]
    n0 = int((y == 0).sum())
    n1 = int((y == 1).sum())
    print(f"[i] held-out flows: benign={n0}  attack={n1}")
    out_b = int(((y_all == 0) & own).sum())
    if out_b:
        print(f"[i] {out_b} benign flows started by this host (dir=out) are left out of the FPR and "
              "the threshold: a detector never blocks this host; see --by-dir")
    late_b, late_a = int(((y_all == 0) & ~act & ~own).sum()), int(((y_all == 1) & ~act & ~own).sum())
    if late_b or late_a:
        print(f"[i] {late_b} benign and {late_a} attack rows are later pieces of a connection "
              "(part cont/mid) and are left out too: a detector judges the row in which a connection starts")
    rec["rows"] = {"benign": n0, "attack": n1, "left_out": {
        "benign_started_by_this_host": out_b, "attack_started_by_this_host": int(((y_all == 1) & own).sum()),
        "benign_later_pieces": late_b, "attack_later_pieces": late_a}}
    rec["table"] = []
    if n0 == 0:
        print("[!] no benign flows here — FPR cannot be measured. "
              "Add a held-out benign capture; that is the whole point.")
    print("\n  thr    FPR      TPR(recall)  precision   (benign flagged / attacks caught)")
    print("  ----  -------  -----------  ---------   --------------------------------")
    for t in [0.50, 0.60, 0.70, 0.80, 0.90, 0.95, 0.99]:
        fp, tp, fpr, tpr, prec = row(t, p, y, n0, n1)
        print(f"  {t:.2f}  {fpr:6.2%}   {tpr:7.2%}      {prec:6.2%}     "
              f"({fp}/{n0} benign, {tp}/{n1} atk)")
        rec["table"].append({"threshold": t, "fp": fp, "tp": tp, "fpr": fpr, "tpr": tpr, "precision": prec})

    # finest grid: smallest threshold whose FPR <= target
    best = None
    for t in np.linspace(0.50, 0.995, a.grid):
        fp, tp, fpr, tpr, prec = row(t, p, y, n0, n1)
        if fpr <= a.target_fpr:
            best = (t, fpr, tpr, prec)
            break
    if a.by_net:
        by_net(df, p, y, a.threshold)
    if a.by_source:
        by_net(df, p, y, a.threshold, col="source", title="by source file")
    if a.by_dir:
        first = starts(df_all)
        by_net(df_all[first], p_all[first], y_all[first], a.threshold, col="dir",
               title="by direction (in = started by another host; out is never acted on)")
    rec["lowest_threshold_meeting_target"] = (
        None if best is None or n0 == 0 else
        {"threshold": float(best[0]), "fpr": best[1], "tpr": best[2], "precision": best[3]})
    if a.record:
        record.write(a.record, rec)
        print(f"\n[+] result kept in {a.record}")
    else:
        print("\n[i] this result is not kept: add --record FILE to keep it with the sha256 of the "
              "model and of each data file")

    print()
    if n0 == 0:
        return
    if best:
        t, fpr, tpr, prec = best
        print(f"[+] lowest threshold meeting the target: {t:.2f}")
        print(f"    FPR {fpr:.2%} (<= target {a.target_fpr:.2%})"
              + (f"; catches {tpr:.1%} of held-out attacks at precision {prec:.1%}" if n1 else
                 "; no held-out attack flows given, so detection was not measured"))
        if n0 < 300:
            print(f"[!] only {n0} held-out benign flows: 0 false positives here still allows a "
                  f"true rate up to ~{3 / n0:.1%} (rule of three). Hold out more benign traffic.")
        print(f"    use it: copy the model to ml.model and set ml.threshold: {max(t, 0.9):.2f} "
              "in the config (0.90 or higher keeps a safety margin)")
    else:
        print(f"[!] NO threshold in [0.50, 0.99] gets FPR down to {a.target_fpr:.2%}.")
        print("    The model over-flags normal traffic even when almost certain. "
              "Capture MORE DIVERSE benign traffic and retrain — the data is the fix, "
              "not the threshold.")


if __name__ == "__main__":
    main()
