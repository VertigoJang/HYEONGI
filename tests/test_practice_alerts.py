"""Alerts raised during practice mode stay out of the LLM review.

Practice mode stops HYEONGI but not an IDS that is not HYEONGI's (Suricata):
what it says about a practice attack is evidence for judging the recording.
The review reads the alerts of the last hour, so one that runs after
`practice end` would call the practice an attack on this host. It leaves the
alerts of practice windows out and says how many."""
import datetime
import json

import pytest

from hyeongi import practice, triage

NOW = datetime.datetime.now().replace(microsecond=0)


def ago(minutes):
    return NOW - datetime.timedelta(minutes=minutes)


def stamp(t):
    """A practice.log time: local time with its UTC offset."""
    return t.astimezone().strftime("%Y-%m-%dT%H:%M:%S%z")


def eve(t, src, sid=2001219, sig="ET SCAN Potential SSH Scan"):
    return json.dumps({"timestamp": t.astimezone().strftime("%Y-%m-%dT%H:%M:%S.000000%z"),
                       "event_type": "alert", "src_ip": src, "src_port": 40000,
                       "dest_ip": "192.168.35.33", "dest_port": 22,
                       "alert": {"gid": 1, "signature_id": sid, "signature": sig}})


@pytest.fixture
def host(monkeypatch, tmp_path):
    monkeypatch.setattr(practice, "STATE", str(tmp_path / "practice.json"))
    monkeypatch.setattr(practice, "LOG", str(tmp_path / "practice.log"))
    return tmp_path


def log(host, *lines):
    (host / "practice.log").write_text("".join(l + "\n" for l in lines), encoding="utf-8")


def alerts(host, *lines):
    p = host / "eve.json"
    p.write_text("".join(l + "\n" for l in lines), encoding="utf-8")
    return str(p)


# ------------------------------------------------------------ the windows ----
def test_no_log_and_no_state_means_no_window(host):
    assert practice.windows() == []


def test_a_finished_practice_is_its_start_line_to_its_end_line(host):
    log(host, f"{stamp(ago(50))} start lab3 targets=- capture_was=inactive",
        f"{stamp(ago(40))} scrub 192.168.56.101: 3 rows",
        f"{stamp(ago(20))} end after 30 min, checks ok")
    assert practice.windows() == [(ago(50), ago(20))]


def test_the_practice_going_on_now_ends_now(host):
    (host / "practice.json").write_text(json.dumps(
        {"start": "x", "start_epoch": ago(10).timestamp(), "memo": ""}))
    log(host, f"{stamp(ago(10))} start - targets=- capture_was=inactive")
    assert practice.windows(now=NOW) == [(ago(10), NOW)]


def test_a_start_with_no_end_that_is_not_going_on_now_is_left_out(host):
    log(host, f"{stamp(ago(300))} start lost targets=- capture_was=inactive",
        f"{stamp(ago(50))} start lab3 targets=- capture_was=inactive",
        f"{stamp(ago(20))} end after 30 min, checks FAILED")
    assert practice.windows() == [(ago(50), ago(20))]


def test_lines_that_are_not_start_or_end_and_unreadable_times_are_passed_over(host):
    log(host, "", "garbage", "2026-13-99T99:99:99+0900 start x",
        f"{stamp(ago(50))} start a targets=-", f"{stamp(ago(45))} end after 5 min, checks ok")
    assert practice.windows() == [(ago(50), ago(45))]


# ------------------------------------------------------------- the review ----
def test_alerts_of_a_practice_are_left_out_and_counted(host):
    f = alerts(host, eve(ago(55), "203.0.113.9"), eve(ago(45), "192.168.35.166"),
               eve(ago(30), "192.168.35.166"), eve(ago(5), "198.51.100.7"))
    during = triage.in_practice([(ago(50), ago(20))])
    skipped, left = {}, {}
    n, sig, src, per_src = triage.recent_alerts(f, 500, None, skipped, ago(60), during, left)
    assert n == 2 and set(src) == {"203.0.113.9", "198.51.100.7"}
    assert left == {"n": 2} and skipped.get("n", 0) == 0


def test_without_windows_every_alert_is_reviewed_as_before(host):
    f = alerts(host, eve(ago(45), "192.168.35.166"), eve(ago(5), "198.51.100.7"))
    left = {}
    n, _, src, _ = triage.recent_alerts(f, 500, None, {}, ago(60), triage.in_practice([]), left)
    assert n == 2 and left == {}
    assert triage.recent_alerts(f, 500, None, {}, ago(60))[0] == 2


def test_ignored_alerts_are_still_counted_as_skipped_not_as_practice(host):
    f = alerts(host, eve(ago(45), "192.168.35.166"),
               eve(ago(5), "198.51.100.7", 2210016, "SURICATA STREAM CLOSEWAIT FIN out of window"))
    ignore = triage.Ignore([], ["1:2210016"], [], [])
    skipped, left = {}, {}
    n = triage.recent_alerts(f, 500, ignore, skipped, ago(60),
                             triage.in_practice([(ago(50), ago(20))]), left)[0]
    assert n == 0 and left == {"n": 1} and skipped == {"n": 1}


def test_the_per_ip_evidence_leaves_them_out_too(host):
    f = alerts(host, eve(ago(45), "192.168.35.166"), eve(ago(30), "192.168.35.166"),
               eve(ago(5), "192.168.35.166"))
    s = triage.ip_summary(f, ["192.168.35.166"], 60,
                          during=triage.in_practice([(ago(50), ago(20))]))["192.168.35.166"]
    assert s["alerts"] == 1 and s["first"] == s["last"] == ago(5)
    assert triage.ip_summary(f, ["192.168.35.166"], 60)["192.168.35.166"]["alerts"] == 3


def test_an_alert_whose_time_cannot_be_read_stays_in_the_review(host):
    bad = json.dumps({"timestamp": "not a time", "event_type": "alert", "src_ip": "198.51.100.7",
                      "alert": {"gid": 1, "signature_id": 1, "signature": "x"}})
    f = alerts(host, bad)
    left = {}
    n = triage.recent_alerts(f, 500, None, {}, None, triage.in_practice([(ago(50), NOW)]), left)[0]
    assert n == 1 and left == {}


@pytest.mark.parametrize("lang", ["Korean", "English"])
def test_the_report_says_how_many_were_left_out(lang):
    t = triage.TEXT[lang]
    args = (t, "m", 0, [], [], {}, False, [], [], None, "", "")
    assert t["practice"].format(k=7) in triage.render(*args, practice_left=7)
    assert t["practice"].format(k=7) not in triage.render(*args)
    assert "practice mode" not in triage.render(*args) and "실습 모드" not in triage.render(*args)


def test_the_review_reads_the_windows_of_this_host(host, capsys):
    log(host, f"{stamp(ago(50))} start lab3 targets=-", f"{stamp(ago(20))} end after 30 min, checks ok")
    f = alerts(host, eve(ago(45), "203.0.113.9"), eve(ago(30), "203.0.113.9"))
    common = ["--alert-file", f, "--settle", "0", "--print-prompt"]
    assert triage.main(common) == 0
    assert "203.0.113.9" not in capsys.readouterr().out
    assert triage.main(common + ["--include-practice"]) == 0
    assert "203.0.113.9" in capsys.readouterr().out


def test_practice_start_says_the_other_ids_is_left_running_on_purpose():
    import inspect
    assert "left running on purpose" in inspect.getsource(practice.start)
