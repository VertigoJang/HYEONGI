"""ml.train and ml.eval keep what a number rests on, and count the rates on the
rows a live detector acts on."""
import csv
import json
import sys

import pytest

pytest.importorskip("pandas")
pytest.importorskip("sklearn")
pytest.importorskip("joblib")

import joblib                           # noqa: E402
import pandas as pd                     # noqa: E402

from hyeongi.features import FEATURES   # noqa: E402
from ml import eval as ml_eval          # noqa: E402
from ml import fp_report, record, train   # noqa: E402


def rows(n, label, direction="in", part="start", net="home"):
    """n flows: attacks are 2 packets of 60 bytes, benign ones 40 packets of 900."""
    out = []
    for i in range(n):
        r = dict.fromkeys(FEATURES, 0)
        r.update(bidirectional_packets=(2 if label else 40) + i % 3,
                 bidirectional_bytes=(120 if label else 36000) + i,
                 src_ip="192.0.2.1", dst_ip="192.0.2.2", dst_port=443, protocol=6,
                 label=label, net=net, dir=direction, part=part)
        out.append(r)
    return out


def write(path, data, drop=()):
    cols = [c for c in FEATURES + ["src_ip", "dst_ip", "dst_port", "protocol", "label", "net", "dir", "part"]
            if c not in drop]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(data)
    return str(path)


def run(monkeypatch, module, *argv):
    monkeypatch.setattr(sys, "argv", [module.__name__] + list(argv))
    module.main()


@pytest.fixture
def trained(monkeypatch, tmp_path, capsys):
    benign = write(tmp_path / "benign.csv", rows(40, 0) + rows(20, 0, "out") + rows(10, 0, "in", "cont"))
    attack = write(tmp_path / "attack.csv", rows(40, 1) + rows(10, 1, "in", "cont"))
    model = str(tmp_path / "m.joblib")
    run(monkeypatch, train, "--data", benign, "--data", attack, "--out", model, "--trees", "5")
    return benign, attack, model, capsys.readouterr().out


def test_train_writes_what_the_model_was_trained_on(trained):
    benign, attack, model, said = trained
    with open(model + ".train.json", encoding="utf-8") as fh:
        rec = json.load(fh)
    assert rec["kind"] == "train" and rec["trees"] == 5 and rec["features"]["count"] == len(FEATURES)
    assert [d["path"] for d in rec["data"]] == [benign, attack]
    assert [d["sha256"] for d in rec["data"]] == [record.sha256(benign), record.sha256(attack)]
    assert rec["data"][0]["rows"] == 70 and rec["data"][0]["benign"] == 70 and rec["data"][1]["attack"] == 50
    assert rec["data"][0]["dir"] == {"in": 50, "out": 20} and rec["data"][0]["part"] == {"start": 60, "cont": 10}
    assert rec["rows"] == {"benign": 70, "attack": 50, "benign_acted_on": 40, "attack_acted_on": 40}
    assert rec["model"]["sha256"] == record.sha256(model)
    assert rec["split"].startswith("random rows") and rec["held_out"]["rows"] == 36
    assert "benign=40 attack=40" in said and "training record: " + model + ".train.json" in said


def test_the_model_carries_the_record_without_directories_or_network_names(trained):
    benign, attack, model, _ = trained
    inside = joblib.load(model)["record"]
    assert [d["path"] for d in inside["data"]] == ["benign.csv", "attack.csv"]
    assert [d["sha256"] for d in inside["data"]] == [record.sha256(benign), record.sha256(attack)]
    assert all(d["net"] is None and d["source"] is None for d in inside["data"]) and inside["args"] == {"trees": 5}
    assert str(benign.rsplit("/", 1)[0]) not in json.dumps(inside)


def test_eval_counts_only_the_rows_a_detector_acts_on(trained, monkeypatch, tmp_path, capsys):
    _, _, model, _ = trained
    held = write(tmp_path / "held.csv",
                 rows(30, 0) + rows(25, 0, "out") + rows(7, 0, "in", "cont") + rows(4, 0, "", "mid")
                 + rows(20, 1) + rows(6, 1, "in", "cont"))
    out = str(tmp_path / "result.json")
    run(monkeypatch, ml_eval, "--model", model, "--data", held, "--record", out)
    said = capsys.readouterr().out
    assert "held-out flows: benign=30  attack=20" in said
    assert "25 benign flows started by this host" in said
    assert "11 benign and 6 attack rows are later pieces" in said
    assert "not held out" not in said and "result kept in " + out in said
    with open(out, encoding="utf-8") as fh:
        rec = json.load(fh)
    assert rec["kind"] == "eval" and rec["model"]["sha256"] == record.sha256(model)
    assert rec["data"][0]["sha256"] == record.sha256(held) and rec["also_trained_on"] == []
    assert rec["rows"] == {"benign": 30, "attack": 20, "left_out": {
        "benign_started_by_this_host": 25, "attack_started_by_this_host": 0,
        "benign_later_pieces": 11, "attack_later_pieces": 6}}
    at90 = [r for r in rec["table"] if r["threshold"] == 0.9][0]
    assert at90["fp"] == 0 and at90["tp"] == 20
    assert rec["model"]["trained"]["data"][0]["path"] == "benign.csv"


def test_eval_says_when_a_file_was_used_for_training(trained, monkeypatch, tmp_path, capsys):
    benign, _, model, _ = trained
    out = str(tmp_path / "result.json")
    run(monkeypatch, ml_eval, "--model", model, "--data", benign, "--record", out)
    assert benign + " is one of the files this model was trained on" in capsys.readouterr().out
    with open(out, encoding="utf-8") as fh:
        assert json.load(fh)["also_trained_on"] == [benign]


def test_eval_without_record_says_the_result_is_not_kept(trained, monkeypatch, tmp_path, capsys):
    _, _, model, _ = trained
    held = write(tmp_path / "held.csv", rows(30, 0))
    run(monkeypatch, ml_eval, "--model", model, "--data", held)
    assert "this result is not kept: add --record FILE" in capsys.readouterr().out
    assert sorted(p.name for p in tmp_path.iterdir()) == ["attack.csv", "benign.csv", "held.csv",
                                                          "m.joblib", "m.joblib.train.json"]


def test_a_model_from_before_rc49_has_no_record(trained, monkeypatch, tmp_path, capsys):
    benign, _, model, _ = trained
    d = joblib.load(model)
    old = str(tmp_path / "old.joblib")
    joblib.dump({"clf": d["clf"], "features": d["features"]}, old)
    run(monkeypatch, ml_eval, "--model", old, "--data", benign)
    said = capsys.readouterr().out
    assert "this model has no training record" in said and "not held out" not in said


def test_rows_without_a_part_count_as_before():
    df = pd.DataFrame(rows(3, 0) + rows(2, 0, "out") + rows(4, 0, "in", "cont") + rows(1, 0, "", "mid"))
    assert int(ml_eval.acted_on(df).sum()) == 3
    assert int(ml_eval.acted_on(df.drop(columns=["part"])).sum()) == 8      # only dir known
    assert int(ml_eval.acted_on(df.drop(columns=["part", "dir"])).sum()) == 10
    assert int(ml_eval.acted_on(df.assign(part="")).sum()) == 8             # --no-replay


def test_fp_report_counts_the_same_rows(trained, monkeypatch, tmp_path, capsys):
    _, _, model, _ = trained
    held = write(tmp_path / "held.csv", rows(30, 0) + rows(25, 0, "out") + rows(7, 0, "in", "cont")
                 + rows(20, 1) + rows(6, 1, "in", "cont"))
    run(monkeypatch, fp_report, "--model", model, "--data", held)
    said = capsys.readouterr().out
    assert "benign 62, false positives 0" in said
    assert "did not start it): benign 30, false positives 0" in said
    assert "connection starts in the row): attacks 20, caught 20 (100.00%)" in said


def test_train_says_how_many_different_rows_there_are(monkeypatch, tmp_path, capsys):
    """150,000 one-packet scan flows can be 40 different rows: the count of rows alone
    says little, and a random split then tests rows the model has already seen."""
    same = rows(1, 1) * 60                                   # one attack row, 60 times
    benign = write(tmp_path / "benign.csv", rows(60, 0))
    attack = write(tmp_path / "attack.csv", same)
    model = str(tmp_path / "m.joblib")
    run(monkeypatch, train, "--data", benign, "--data", attack, "--out", model, "--trees", "5")
    said = capsys.readouterr().out
    assert "different rows (same feature values counted once): benign=60 attack=1" in said
    assert "attack 18 of 18" in said                         # every held-out attack row was in training
    with open(model + ".train.json", encoding="utf-8") as fh:
        rec = json.load(fh)
    assert rec["different_rows"] == {"benign": 60, "attack": 1}
    assert rec["data"][1]["different_rows"] == {"benign": 0, "attack": 1}
    assert rec["held_out"]["same_as_a_training_row"]["attack"] == 18


def test_eval_by_source_names_the_input_files(trained, monkeypatch, tmp_path, capsys):
    _, _, model, _ = trained
    data = [dict(r, source="run1.pcap") for r in rows(20, 1)] + [dict(r, source="run2.pcap") for r in rows(5, 1)] \
        + [dict(r, source="flows-a.csv") for r in rows(30, 0)]
    cols = FEATURES + ["label", "dir", "part", "source"]
    held = str(tmp_path / "held.csv")
    with open(held, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(data)
    out = str(tmp_path / "r.json")
    run(monkeypatch, ml_eval, "--model", model, "--data", held, "--by-source", "--record", out)
    said = capsys.readouterr().out
    assert "by source file at threshold 0.90" in said
    assert "run1.pcap" in said and "run2.pcap" in said and "flows-a.csv" in said
    with open(out, encoding="utf-8") as fh:
        rec = json.load(fh)
    assert rec["data"][0]["source"] == {"flows-a.csv": 30, "run1.pcap": 20, "run2.pcap": 5}
    assert rec["data"][0]["different_rows"]["attack"] == 20    # 25 rows: run2 repeats five rows of run1
