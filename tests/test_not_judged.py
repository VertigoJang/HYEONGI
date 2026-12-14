"""ml.train says when its data holds rows a live detector never judges.

ml.train learns from every row it is given; leaving out the flows this host
started and the later pieces of a connection is ml.make_dataset's job (--dir in
--part start). Without the two options nothing said so: the recordings of
2026-12-13 on the home network came out with 3 rows labelled attack that were
the laptop's own SSH session and one of its multicast packets."""
import sys

import pytest

pytest.importorskip("pandas")
pytest.importorskip("sklearn")
pytest.importorskip("joblib")

import pandas as pd                     # noqa: E402

from ml import train                    # noqa: E402
from tests.test_ml_records import rows, run, write   # noqa: E402


def test_rows_a_detector_never_judges_are_counted_per_class():
    df = pd.DataFrame(rows(5, 0) + rows(3, 0, "out") + rows(2, 0, "in", "cont") + rows(4, 1)
                      + rows(1, 1, "", "mid") + rows(2, 1, "", "start") + rows(1, 0, "", "start"))
    left = train.not_judged(df)
    assert left["started_by_this_host"] == {"benign": 3, "attack": 0}
    assert left["later_pieces"] == {"benign": 2, "attack": 1}
    assert left["unknown_direction"] == {"benign": 1, "attack": 2}      # a mid piece is a later piece, not this
    assert left["no_columns"] == []


def test_data_made_with_dir_in_and_part_start_gets_no_warning():
    said = []
    left = train.not_judged(pd.DataFrame(rows(5, 0) + rows(5, 1)))
    assert train.warn_not_judged(left, said.append) is False and said == []


def test_data_without_the_columns_cannot_be_judged_and_says_so():
    df = pd.DataFrame(rows(5, 0) + rows(5, 1)).drop(columns=["dir", "part"])
    left = train.not_judged(df)
    assert left["no_columns"] == ["dir", "part"]
    assert left["started_by_this_host"] == left["later_pieces"] == left["unknown_direction"] == {"benign": 0, "attack": 0}
    said = []
    assert train.warn_not_judged(left, said.append) is True
    assert "no `dir`, `part` column" in said[0]


def test_training_warns_and_keeps_the_counts(monkeypatch, tmp_path, capsys):
    benign = write(tmp_path / "benign.csv", rows(40, 0) + rows(20, 0, "out"))
    attack = write(tmp_path / "attack.csv", rows(40, 1) + rows(6, 1, "in", "mid") + rows(3, 1, "", "start"))
    model = str(tmp_path / "m.joblib")
    run(monkeypatch, train, "--data", benign, "--data", attack, "--out", model, "--trees", "5")
    said = capsys.readouterr().out
    assert "WARNING: the training data holds rows a live detector never judges" in said
    assert "(dir=out) benign=20 attack=0" in said and "(part cont/mid) benign=0 attack=6" in said
    assert "--dir in --part start" in said
    assert "rows without a known direction: benign=0 attack=3" in said
    import json
    with open(model + ".train.json", encoding="utf-8") as fh:
        rec = json.load(fh)
    assert rec["not_judged"]["started_by_this_host"] == {"benign": 20, "attack": 0}
    assert rec["not_judged"]["unknown_direction"] == {"benign": 0, "attack": 3}


def test_training_on_clean_data_says_nothing_new(monkeypatch, tmp_path, capsys):
    benign = write(tmp_path / "benign.csv", rows(40, 0))
    attack = write(tmp_path / "attack.csv", rows(40, 1))
    run(monkeypatch, train, "--data", benign, "--data", attack, "--out", str(tmp_path / "m.joblib"), "--trees", "5")
    assert "WARNING: the training data holds" not in capsys.readouterr().out
