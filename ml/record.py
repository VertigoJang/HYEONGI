"""What a model was trained on, and how an evaluation came out, kept as JSON.

ml.train stores a record inside the model file and writes the same record, with
the sha256 of the model file, to <model>.train.json. ml.eval --record FILE
writes its result. Every data file is named with its sha256 and its row counts,
so a number can be traced to the rows behind it, and an evaluation can tell
when it is given a file the model was trained on.
"""
import hashlib, json, os, platform, time

import hyeongi


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def counts(df, col):
    """Rows per value of `col`; None when the dataset has no such column."""
    if col not in df.columns:
        return None
    v = df[col].fillna("").astype(str).replace("", "unknown").value_counts()
    return {str(k): int(n) for k, n in v.items()}


def row_ids(df, features):
    """One number per row that is the same for rows with the same feature values."""
    import pandas as pd
    return pd.util.hash_pandas_object(df[features].fillna(0.0).astype("float64"), index=False).to_numpy()


def different(df, features):
    """How many different rows there are per class: rows with the same feature
    values count once. 150,000 one-packet scan flows can be 40 different rows."""
    ids, y = row_ids(df, features), df["label"].astype(int).to_numpy()
    return {"benign": int(len(set(ids[y == 0]))), "attack": int(len(set(ids[y == 1])))}


def describe(path, df, features=None):
    """One data file: where it is, its sha256, and what its rows are."""
    y = df["label"].astype(int)
    out = {"path": os.path.abspath(path), "sha256": sha256(path), "bytes": os.path.getsize(path),
           "rows": int(len(df)), "benign": int((y == 0).sum()), "attack": int((y == 1).sum()),
           "net": counts(df, "net"), "dir": counts(df, "dir"), "part": counts(df, "part"),
           "source": counts(df, "source")}
    if features is not None:
        out["different_rows"] = different(df, features)
    return out


def versions():
    out = {"python": platform.python_version()}
    for name in ("sklearn", "numpy", "pandas", "joblib"):
        try:
            out[name] = __import__(name).__version__
        except Exception:
            out[name] = None
    return out


def header(kind, args):
    return {"kind": kind, "hyeongi": hyeongi.__version__, "when": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "versions": versions(), "args": dict(vars(args))}


def features_id(features):
    return {"count": len(features), "sha256": hashlib.sha256("\n".join(features).encode()).hexdigest()}


def write(path, rec):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(rec, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)
