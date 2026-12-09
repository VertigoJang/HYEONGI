"""The flow log writes the `part` column; old files are deleted for the disk
they take, not for how many there are, never silently, and never with keep: 0;
a nearly full disk stops the writing instead of deleting training data."""
import csv
import logging
import os
import shutil
import types

from hyeongi import flowlog
from hyeongi.features import FEATURES


def a_flow():
    return types.SimpleNamespace(src_ip="203.0.113.7", src_port=443, dst_ip="192.168.0.10", dst_port=50000,
                                 protocol=6, bidirectional_first_seen_ms=1795400000000)


def rows(path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def test_a_row_carries_net_dir_and_part(tmp_path):
    log = flowlog.FlowLogger(str(tmp_path))
    log.write(a_flow(), "home", "out", "cont")
    log.write(a_flow())
    log.close()
    (name,) = os.listdir(tmp_path)
    first, second = rows(tmp_path / name)
    assert (first["net"], first["dir"], first["part"]) == ("home", "out", "cont")
    assert (second["net"], second["dir"], second["part"]) == ("unknown", "", "")
    assert list(first) == flowlog.META + FEATURES


def old_file(tmp_path, name, size):
    (tmp_path / name).write_bytes(b"x" * size)


def test_many_small_files_are_kept(tmp_path):
    """100 files of a few kB each (a daemon restarted often) are far below the
    budget of 100 full files: none is deleted when a new one starts."""
    for i in range(100):
        old_file(tmp_path, "flows-20261112-1300%02d.csv" % i, 5000)
    log = flowlog.FlowLogger(str(tmp_path), rows_per_file=50000, keep=100)
    log.write(a_flow())
    log.close()
    assert len(os.listdir(tmp_path)) == 101


def test_the_oldest_files_go_when_the_budget_is_exceeded(tmp_path):
    budget = 2 * 10 * flowlog.BYTES_PER_ROW                  # keep=2 files of 10 rows: 8000 bytes
    for i, size in enumerate([3000, 3000, 3000, 3000]):
        old_file(tmp_path, "flows-20261112-13000%d.csv" % i, size)
    log = flowlog.FlowLogger(str(tmp_path), rows_per_file=10, keep=2)
    log.write(a_flow())
    log.close()
    left = sorted(f for f in os.listdir(tmp_path) if f.startswith("flows-"))
    assert "flows-20261112-130000.csv" not in left and "flows-20261112-130001.csv" not in left
    assert "flows-20261112-130002.csv" in left and "flows-20261112-130003.csv" in left
    assert sum(os.path.getsize(tmp_path / f) for f in left) <= budget


def test_the_file_being_written_is_never_deleted(tmp_path):
    old_file(tmp_path, "flows-20261112-130000.csv", 50000)
    log = flowlog.FlowLogger(str(tmp_path), rows_per_file=1, keep=1)    # a budget of 400 bytes
    log.write(a_flow())
    log.close()
    (name,) = [f for f in os.listdir(tmp_path) if f.startswith("flows-")]
    assert name != "flows-20261112-130000.csv" and len(rows(tmp_path / name)) == 1


def test_a_deletion_is_logged_and_listed(tmp_path, caplog):
    for i in range(3):
        old_file(tmp_path, "flows-20261112-13000%d.csv" % i, 3000)
    with caplog.at_level(logging.WARNING, logger="hyeongi"):
        log = flowlog.FlowLogger(str(tmp_path), rows_per_file=10, keep=1)   # 4000 bytes
        log.write(a_flow())
        log.close()
    listed = (tmp_path / "pruned.log").read_text().splitlines()
    assert [line.split()[1] for line in listed] == ["flows-20261112-130000.csv", "flows-20261112-130001.csv",
                                                    "flows-20261112-130002.csv"]
    assert all(line.endswith("3000 keep=1") for line in listed)
    assert sum("deleted the oldest flow log" in r.getMessage() for r in caplog.records) == 3


def test_keep_0_deletes_nothing(tmp_path):
    for i in range(5):
        old_file(tmp_path, "flows-20261112-13000%d.csv" % i, 50000)
    log = flowlog.FlowLogger(str(tmp_path), rows_per_file=1, keep=0)
    log.write(a_flow())
    log.close()
    assert len([f for f in os.listdir(tmp_path) if f.startswith("flows-")]) == 6
    assert not (tmp_path / "pruned.log").exists()


def test_a_full_disk_stops_the_writing_and_deletes_nothing(tmp_path, monkeypatch, caplog):
    old_file(tmp_path, "flows-20261112-130000.csv", 3000)
    free = {"mb": 100}
    monkeypatch.setattr(shutil, "disk_usage",
                        lambda path: types.SimpleNamespace(free=free["mb"] * flowlog.MB))
    now = {"t": 1000.0}
    monkeypatch.setattr(flowlog.time, "monotonic", lambda: now["t"])
    with caplog.at_level(logging.WARNING, logger="hyeongi"):
        log = flowlog.FlowLogger(str(tmp_path), rows_per_file=1, keep=0, min_free_mb=2048)
        log.write(a_flow())
        log.write(a_flow())
        assert os.listdir(tmp_path) == ["flows-20261112-130000.csv"]          # nothing written, nothing deleted
        assert log.skipped == 2
        free["mb"] = 5000
        log.write(a_flow())                                                    # not looked at again yet
        assert log.skipped == 3
        now["t"] += flowlog.DISK_CHECK_S
        log.write(a_flow())
        log.close()
    assert log.skipped == 0
    msgs = [r.getMessage() for r in caplog.records]
    assert any("flow logging stopped: 100 MB free" in m for m in msgs)
    assert any("goes on" in m and "3 flows were not logged" in m for m in msgs)
    written = [f for f in os.listdir(tmp_path) if f.startswith("flows-") and f != "flows-20261112-130000.csv"]
    assert len(written) == 1 and len(rows(tmp_path / written[0])) == 1
