"""Ollama only while a review needs it (triage.start_cmd / stop_cmd)."""
import datetime, json

import pytest

from hyeongi import triage


class Fake:
    """Stands in for the two commands and for Ollama: up after `after` polls once started."""

    def __init__(self, after=0, start_rc=0, stop_rc=0, up=False):
        self.calls, self.after, self.start_rc, self.stop_rc, self.is_up, self.polls = [], after, start_rc, stop_rc, up, 0
        self.started = False

    def run(self, cmd, timeout=60):
        self.calls.append(cmd)
        if cmd == "START":
            self.started = self.start_rc == 0
            return self.start_rc, "boom" if self.start_rc else ""
        self.started = self.is_up = False
        return self.stop_rc, "nope" if self.stop_rc else ""

    def up(self, host, timeout=3):
        if self.is_up:
            return True
        if self.started:
            self.polls += 1
            return self.polls > self.after
        return False


def engine(f, start="START", stop="STOP", wait=5):
    return triage.Engine("http://x", start, stop, wait, run=f.run, up=f.up, sleep=lambda s: None)


def test_without_a_start_command_nothing_is_run():
    f = Fake()
    with engine(f, start="", stop="STOP"):
        pass
    assert f.calls == []


def test_start_before_and_stop_after():
    f = Fake(after=2)
    with engine(f):
        assert f.calls == ["START"] and f.up("http://x")
    assert f.calls == ["START", "STOP"]


def test_both_are_run_when_ollama_already_answers():
    f = Fake(up=True)
    with engine(f):
        pass
    assert f.calls == ["START", "STOP"]


def test_stop_is_run_when_the_review_fails():
    f = Fake()
    with pytest.raises(ValueError):
        with engine(f):
            raise ValueError("model said nonsense")
    assert f.calls == ["START", "STOP"]


def test_a_failed_start_is_an_error_and_stop_is_still_run():
    f = Fake(start_rc=1)
    with pytest.raises(RuntimeError, match="start command failed"):
        with engine(f):
            pass
    assert f.calls == ["START", "STOP"]


def test_ollama_that_never_answers_is_an_error_and_stop_is_run_once():
    f = Fake(after=99)
    with pytest.raises(RuntimeError, match="did not answer within 3 s"):
        with engine(f, wait=3):
            pass
    assert f.calls == ["START", "STOP"]


def test_a_failed_stop_is_said_and_does_not_hide_the_review(capsys):
    f = Fake(stop_rc=5)
    with engine(f):
        pass
    assert "stop command failed (exit 5)" in capsys.readouterr().out


def test_commands_run_without_a_shell():
    rc, out = triage.run_hook("echo a && echo b")
    assert rc == 0 and out == "a && echo b"
    rc, out = triage.run_hook("/nonexistent/hyeongi-no-such-command")
    assert rc == 127


def eve(src):
    now = datetime.datetime.now().astimezone().strftime("%Y-%m-%dT%H:%M:%S.000000%z")
    return json.dumps({"timestamp": now, "event_type": "alert", "src_ip": src, "src_port": 4000,
                       "dest_ip": "192.0.2.10", "dest_port": 22, "proto": "TCP",
                       "alert": {"gid": 1, "signature_id": 2001219, "rev": 1,
                                 "signature": "ET SCAN Potential SSH Scan", "severity": 2}})


def run_review(tmp_path, monkeypatch, lines, extra=()):
    p = tmp_path / "eve.json"
    p.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    f = Fake()
    monkeypatch.setattr(triage, "run_hook", f.run)
    monkeypatch.setattr(triage, "reachable", f.up)
    monkeypatch.setattr(triage, "blocked_ips", lambda backend: [])
    asked = []

    def ask(host, model, prompt, *a, **k):
        asked.append(model)
        assert f.started, "the model was asked before the start command"
        return json.dumps({"situation": "s", "verdicts": [], "actions": []})
    monkeypatch.setattr(triage, "ask_with_fallback", ask)
    rc = triage.main(["--alert-file", str(p), "--settle", "0", "--out", str(tmp_path / "r.txt"),
                      "--start-cmd", "START", "--stop-cmd", "STOP", *extra])
    return rc, f, asked


def test_a_review_with_nothing_to_judge_starts_nothing(tmp_path, monkeypatch, capsys):
    rc, f, asked = run_review(tmp_path, monkeypatch, [])
    assert rc == 0 and f.calls == [] and asked == []
    assert "llm: asking" not in capsys.readouterr().out


def test_a_review_that_asks_the_model_starts_and_stops_and_says_so(tmp_path, monkeypatch, capsys):
    rc, f, asked = run_review(tmp_path, monkeypatch, [eve("203.0.113.3")])
    out = capsys.readouterr().out
    assert asked == ["qwen2.5:7b"] and f.calls == ["START", "STOP"]
    assert "[*] llm: asking qwen2.5:7b about 1 IPs" in out and "llm: stopped after the review" in out


def test_engine_check_asks_the_model_nothing(tmp_path, monkeypatch, capsys):
    f = Fake()
    monkeypatch.setattr(triage, "_post_get", lambda host, path, timeout=5: {"models": [{"name": "qwen2.5:7b"}]})
    a = type("A", (), {"host": "http://x", "start_cmd": "START", "stop_cmd": "STOP", "start_wait": 3,
                       "model": "qwen2.5:7b"})
    f2 = Fake()
    assert triage.engine_check(a, run=f.run, up=f.up) == 0 and f.calls == ["START", "STOP"]
    a.model = "other:1b"
    assert triage.engine_check(a, run=f2.run, up=f2.up) == 1 and f2.calls == ["START", "STOP"]
    assert "missing (has: qwen2.5:7b)" in capsys.readouterr().out


def test_the_daemon_keeps_the_llm_lines_of_a_review():
    import os
    with open(os.path.join(os.path.dirname(triage.__file__), "daemon.py"), encoding="utf-8") as fh:
        src = fh.read()
    assert 'if " llm: " in line or "Ollama" in line:' in src
