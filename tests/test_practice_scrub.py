"""`practice scrub` during a practice rewrites a flow log; `practice end` must not
take that for traffic written during the practice (it did on the test laptop on
2026-12-09: a scrub 3 minutes into the practice made two checks fail), but must
still notice a file written after scrub left it."""
import json
import os
import time

import pytest

import hyeongi.collect
from hyeongi import config, practice, practicerec

HEAD = "ts_ms,src_ip,src_port,dst_ip,dst_port\n"


@pytest.fixture
def lab(monkeypatch, tmp_path):
    flows = tmp_path / "flows"
    flows.mkdir()
    conf = tmp_path / "hyeongi.yaml"
    conf.write_text("backend: nft\ncapture:\n  dir: %s\n" % flows)
    log = flows / "flows-20261123-142239.csv"
    log.write_text(HEAD + "1,192.168.35.166,40000,172.28.128.103,22\n"
                          "2,192.168.35.166,40001,192.168.35.1,53\n")
    t0 = time.time() - 600
    os.utime(log, (t0 - 3600, t0 - 3600))                  # written the day before the practice
    st = os.stat(log)
    state = tmp_path / "practice.json"
    state.write_text(json.dumps({
        "start": "2026-11-24 11:21:11", "start_epoch": t0, "memo": "HW6", "targets": ["172.28.128.103"],
        "capture_was": "active", "enabled_before": [],
        "last_flow": {"name": log.name, "mtime": st.st_mtime, "size": st.st_size}}))
    calls = []
    monkeypatch.setattr(config, "DEFAULT_PATH", str(conf))
    monkeypatch.setattr(practice, "STATE", str(state))
    monkeypatch.setattr(practice, "LOG", str(tmp_path / "practice.log"))
    monkeypatch.setattr(practice, "_systemctl", lambda action, *units: calls.append((action,) + units))
    up = {"hyeongid": "inactive"}                               # stopped during the practice
    monkeypatch.setattr(practice, "_active", lambda unit: up.get(unit, "active"))
    monkeypatch.setattr(practice, "_enabled", lambda unit: "enabled")
    monkeypatch.setattr(practice, "collect", lambda argv: calls.append(("collect",) + tuple(argv)))
    monkeypatch.setattr(practice.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(practice, "pause_reason", lambda: "practice: HW6")
    monkeypatch.setattr(hyeongi.collect, "paused", lambda: False)
    monkeypatch.setattr(practicerec, "running", lambda: False)
    return {"log": log, "state": state, "up": up}


def test_a_scrub_during_the_practice_is_not_traffic(lab, capsys):
    assert practice.scrub("172.28.128.103") == 0
    assert "172.28.128.103" not in lab["log"].read_text()
    assert lab["log"].name in json.loads(lab["state"].read_text())["scrubbed"]
    lab["up"]["hyeongid"] = "active"                           # practice end starts it again
    assert practice.end() == 0
    out = capsys.readouterr().out
    assert "[OK] flow log from before the practice unchanged" in out
    assert "rewritten only by practice scrub" in out
    assert "[OK] no flow log written during the practice" in out
    assert "[OK] no flow rows with target 172.28.128.103" in out


def test_writing_after_the_scrub_is_still_caught(lab, capsys):
    practice.scrub("172.28.128.103")
    with open(lab["log"], "a", encoding="utf-8") as f:          # something wrote after scrub
        f.write("3,192.168.35.166,40002,192.168.35.1,53\n")
    assert practice.end() == 1
    out = capsys.readouterr().out
    assert "[!!] flow log from before the practice unchanged" in out
    assert "[!!] flow logs written during the practice: " + lab["log"].name in out


def test_a_scrub_outside_practice_mode_leaves_no_state(lab, tmp_path):
    os.unlink(lab["state"])
    assert practice.scrub("172.28.128.103") == 0
    assert not os.path.exists(lab["state"])
