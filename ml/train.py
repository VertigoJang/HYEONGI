#!/usr/bin/env python3
"""Train a RandomForest flow classifier on a labelled nfstream dataset.

  python3 -m ml.train --data flows.csv --out model.joblib

What the model was trained on is kept: a record (each data file with its sha256
and row counts, the split, the result on the held-out part) is written to
<out>.train.json together with the sha256 of the model file, and stored inside
the model file (there without directories and network names). ml.eval reads it
from the model to tell when it is given a file the model was trained on.
"""
import argparse, joblib, os
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
import sys
from hyeongi.features import FEATURES
from ml import record
from ml.eval import acted_on, starts


def not_judged(df):
    """Rows of a training set that a live detector never judges, and rows whose
    direction nobody knows, each as {"benign": n, "attack": n}:

      started_by_this_host  `dir` out: the source is this host, never acted on
      later_pieces          `part` cont / mid: only the row in which a connection
                            starts is judged
      unknown_direction     a connection starts in the row, but neither end is
                            this host (a neighbour's multicast), or nobody saw
                            who started it. In a recording such a row is labelled
                            attack only because the attacker's address is in it
      no_columns            the columns among `dir` / `part` the data lacks; the
                            counts above cannot be made for them

    ml.train learns from every row it is given; ml.make_dataset --dir in --part
    start is what leaves these out."""
    y = df["label"].astype(int).to_numpy()
    d = df["dir"].fillna("").astype(str).to_numpy() if "dir" in df.columns else None
    first = starts(df)

    def per_class(mask):
        return {"benign": int((mask & (y == 0)).sum()), "attack": int((mask & (y == 1)).sum())}

    out = d == "out" if d is not None else np.zeros(len(df), bool)
    unknown = (d == "") & first if d is not None else np.zeros(len(df), bool)
    return {"started_by_this_host": per_class(out), "later_pieces": per_class(~first & ~out),
            "unknown_direction": per_class(unknown),
            "no_columns": [c for c in ("dir", "part") if c not in df.columns]}


def warn_not_judged(left, say=print):
    """Say what not_judged found. Returns True when something was said."""
    own, late, unknown = left["started_by_this_host"], left["later_pieces"], left["unknown_direction"]
    said = False
    if sum(own.values()) or sum(late.values()):
        said = True
        say(f"[!] WARNING: the training data holds rows a live detector never judges: started by this "
            f"host (dir=out) benign={own['benign']} attack={own['attack']}; later pieces of a connection "
            f"(part cont/mid) benign={late['benign']} attack={late['attack']}. The model learns from "
            "them all the same.\n"
            "    Make the datasets again with: python3 -m ml.make_dataset ... --dir in --part start")
    if sum(unknown.values()):
        said = True
        say(f"[!] WARNING: rows without a known direction: benign={unknown['benign']} "
            f"attack={unknown['attack']}. Neither end is this host (a neighbour's multicast), or nobody "
            "saw who started the connection. In a recording they are labelled attack only because the "
            "attacker's address is in them.\n"
            "    --dir in leaves them out; name this host for PCAPs with --this-host")
    if left["no_columns"]:
        said = True
        say(f"[!] WARNING: the data has no `{'`, `'.join(left['no_columns'])}` column: it cannot be told "
            "which rows a live detector would judge (a dataset made before rc46, or not by ml.make_dataset)")
    return said


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", action="append", required=True, help="labelled CSV (repeatable)")
    ap.add_argument("--out", default="model.joblib")
    ap.add_argument("--trees", type=int, default=100)
    a = ap.parse_args()
    frames = [pd.read_csv(d) for d in a.data]
    rec = record.header("train", a)
    rec["data"] = [record.describe(d, f, FEATURES) for d, f in zip(a.data, frames)]
    df = pd.concat(frames, ignore_index=True)
    X = df[FEATURES].fillna(0.0); y = df["label"].astype(int)
    strat = y if y.nunique() > 1 and (y.value_counts().min() >= 2) else None
    if len(df) >= 10 and strat is not None:
        Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, random_state=42, stratify=strat)
        rec["split"] = "random rows, 70 % train / 30 % held out, stratified, random_state 42"
    else:
        Xtr, Xte, ytr, yte = X, X, y, y  # tiny smoke dataset
        rec["split"] = "none: the result below is on the training rows themselves"
    n0 = int((y == 0).sum()); n1 = int((y == 1).sum())
    print(f"[i] dataset: benign={n0} attack={n1}")
    diff = record.different(df, FEATURES)
    rec["different_rows"] = diff
    print(f"[i] different rows (same feature values counted once): benign={diff['benign']} attack={diff['attack']}")
    act = acted_on(df)
    j0, j1 = int(((y == 0) & act).sum()), int(((y == 1) & act).sum())
    rec["rows"] = {"benign": n0, "attack": n1, "benign_acted_on": j0, "attack_acted_on": j1}
    if not act.all():
        print(f"[i] of these, rows a live detector acts on (a connection starts in the row, and "
              f"this host did not start it): benign={j0} attack={j1}")
    rec["not_judged"] = not_judged(df)
    warn_not_judged(rec["not_judged"])
    if n0 == 0 or n1 == 0:
        sys.exit("[!] need both benign (0) and attack (1) flows to train")
    minor = min(n0, n1) / (n0 + n1)
    if minor < 0.2:
        print(f"[!] WARNING: classes are imbalanced (minority {minor:.1%}). "
              "The model will over-predict the majority class; gather more balanced data.")
    clf = RandomForestClassifier(n_estimators=a.trees, n_jobs=-1, random_state=42, class_weight="balanced")
    clf.fit(Xtr.values, ytr)

    yp = clf.predict(Xte.values)
    print(classification_report(yte, yp, zero_division=0))

    # confusion matrix: the off-diagonals are the mistakes we care about
    cm = confusion_matrix(yte, yp, labels=[0, 1])
    (tn, fp), (fn, tp) = cm
    print("confusion (held-out split):")
    print(f"             pred_benign  pred_attack")
    print(f"  benign     {tn:>10}  {fp:>10}   <- {fp} false positives")
    print(f"  attack     {fn:>10}  {tp:>10}   <- {fn} missed attacks")
    rec["held_out"] = {"rows": int(len(yte)), "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}
    if Xte is not X:
        seen = set(record.row_ids(Xtr, FEATURES))
        same = np.isin(record.row_ids(Xte, FEATURES), list(seen))
        s0, s1 = int((same & (yte.to_numpy() == 0)).sum()), int((same & (yte.to_numpy() == 1)).sum())
        m0, m1 = int((yte == 0).sum()), int((yte == 1).sum())
        rec["held_out"]["same_as_a_training_row"] = {"benign": s0, "attack": s1}
        print(f"[i] held-out rows that are the same as a training row: benign {s0} of {m0}, "
              f"attack {s1} of {m1}: on those the result above says nothing new")

    # which features the model leans on (over-reliance on one is a red flag)
    imp = sorted(zip(FEATURES, clf.feature_importances_), key=lambda x: -x[1])[:10]
    print("top features:", ", ".join(f"{f}={w:.2f}" for f, w in imp))
    rec["trees"] = a.trees
    rec["features"] = record.features_id(FEATURES)
    rec["top_features"] = [[f, round(float(w), 4)] for f, w in imp]

    if strat is not None and len(df) >= 10:
        print("[i] this split came from the SAME captures. For an honest false-positive "
              "number, run: python3 -m ml.eval --model {} --data <held-out benign>.csv".format(a.out))

    # inside the model: no directories and no network names, in case the model is passed on
    inside = dict(rec, args={"trees": a.trees},
                  data=[dict(x, path=os.path.basename(x["path"]), net=None, source=None) for x in rec["data"]])
    joblib.dump({"clf": clf, "features": FEATURES, "record": inside}, a.out)
    print(f"[+] saved {a.out}")
    side = dict(rec, model={"path": os.path.abspath(a.out), "sha256": record.sha256(a.out),
                            "bytes": os.path.getsize(a.out)})
    record.write(a.out + ".train.json", side)
    print(f"[+] training record: {a.out}.train.json")

if __name__ == "__main__":
    main()
