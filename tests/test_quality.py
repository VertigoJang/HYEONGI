"""`hyeongi quality`: what a day of the flow log holds."""
import csv, datetime, json, os, time

import pytest

from hyeongi import quality
from hyeongi.flowlog import META

DAY = datetime.date(2026, 12, 19)
T0 = datetime.datetime(2026, 12, 19).timestamp()


def row(at, d="", part="start", proto=6, port=443, src="203.0.113.5", net="home"):
    """One flow-log row `at` seconds into DAY."""
    return {"ts_ms": int((T0 + at) * 1000), "src_ip": src, "src_port": 40000, "dst_ip": "192.0.2.1",
            "dst_port": port, "protocol": proto, "net": net, "dir": d, "part": part}


def write(tmp_path, rows, name="flows-20261219-000000.csv", mtime=T0 + 86000):
    p = tmp_path / name
    with open(p, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=META + ["bidirectional_packets"], restval=0)
        w.writeheader(); w.writerows(rows)
    os.utime(p, (mtime, mtime))
    return str(tmp_path)


def rep(d, **k):
    return quality.report(DAY, d, now=k.pop("now", T0 + 86400 + 10), **k)


def test_inbound_starts_are_counted_by_where_they_go(tmp_path):
    d = write(tmp_path, [
        row(60, "in", port=8080), row(70, "in", port=8443), row(80, "in", proto=17, port=8053),
        row(90, "in", port=22, src="203.0.113.6"), row(100, "in", port=445),
        row(110, "in", "cont", port=8080),            # not the beginning of a connection
        row(120, "out", port=443), row(130, "", port=5353, proto=17)])
    r = rep(d, generator_ports=["tcp/8080", "tcp/8443", "udp/8053"])
    assert r["rows"] == 8 and r["dir"] == {"in": 6, "out": 1, "none": 1}
    assert (r["inbound_starts"], r["generator"], r["ssh"], r["other"]) == (5, 3, 1, 1)
    assert r["outbound_starts"] == 1 and r["sources"] == 2 and r["kinds"] == 5
    assert ("tcp/22", 1) in r["top"] and r["nets"] == ["home"]


def test_only_rows_of_the_day_count(tmp_path):
    d = write(tmp_path, [row(-5, "in"), row(0, "in"), row(86399, "in"), row(86400, "in")])
    assert rep(d)["inbound_starts"] == 2


def test_hours_with_inbound_and_the_longest_gap(tmp_path):
    d = write(tmp_path, [row(0), row(3 * 3600 + 5, "in"), row(3 * 3600 + 900, "in"), row(20 * 3600, "in")])
    r = rep(d)
    assert r["hours"] == 2 and r["minutes_with_rows"] == 4 and r["minutes_of_day"] == 1440
    assert r["longest_gap_min"] == 20 * 60 - (3 * 60 + 15) - 1      # 03:15 to 20:00, both ends have rows


def test_a_day_that_is_not_over_is_partial_and_its_gap_stops_now(tmp_path):
    d = write(tmp_path, [row(0), row(600)])
    r = rep(d, now=T0 + 1800)
    assert r["partial"] and r["minutes_of_day"] == 30 and r["longest_gap_min"] == 19


def test_rows_inside_a_practice_or_a_recording_are_counted(tmp_path):
    d = write(tmp_path, [row(100, "in"), row(200, "in"), row(5000, "in")])
    r = rep(d, practice=[(T0 + 150, T0 + 250)], attacks=[(T0 + 50, T0 + 120), (T0 + 4000, T0 + 6000)])
    assert r["in_practice"] == 1 and r["in_recording"] == 2


def test_thin_names_what_is_short(tmp_path):
    d = write(tmp_path, [row(i * 60, "in", port=8080 + i % 5, src=f"203.0.113.{i % 3}") for i in range(600)])
    assert rep(d)["thin"] == []                                    # 600 starts, 10 hours, 3 sources, 5 kinds
    assert rep(d, thin={"sources": 4, "hours": 11})["thin"] == ["hours", "sources"]
    (tmp_path / "x").mkdir()
    d2 = write(tmp_path / "x", [row(60, "in")])
    assert rep(d2)["thin"] == ["inbound_starts", "hours", "sources", "kinds"]


def test_files_are_picked_by_their_name_and_their_time(tmp_path):
    write(tmp_path, [row(10)], "flows-20261218-120000.csv", mtime=T0 - 100)       # ended before the day
    write(tmp_path, [row(10)], "flows-20261218-230000.csv", mtime=T0 + 500)       # runs into the day
    write(tmp_path, [row(10)], "flows-20261220-000500.csv", mtime=T0 + 90000)     # begins after it
    got = [os.path.basename(f) for f in quality.files_for(str(tmp_path), DAY)]
    assert got == ["flows-20261218-230000.csv"]


def test_a_row_without_a_time_is_counted_as_unreadable(tmp_path):
    d = write(tmp_path, [row(10, "in"), dict(row(20, "in"), ts_ms="")])
    r = rep(d)
    assert r["rows"] == 1 and r["unreadable"] == 1


def test_recordings_are_read_from_their_notes(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps({"name": "a", "start_epoch": 1000.0, "seconds": 60}))
    (tmp_path / "b.json").write_text("not json")
    (tmp_path / "c.json").write_text(json.dumps({"name": "c"}))
    assert quality.recordings(str(tmp_path)) == [(1000.0, 1060.0)]


def test_the_line_and_the_saved_day_hold_no_address(tmp_path, monkeypatch, capsys):
    flows = tmp_path / "flows"; flows.mkdir()
    write(flows, [row(60, "in", port=8080, src="203.0.113.77"), row(70, "in", port=22, src="198.51.100.9")])
    cfg = tmp_path / "c.yaml"
    cfg.write_text(f"capture:\n  dir: {flows}\nquality:\n  generator_ports: [tcp/8080]\n")
    monkeypatch.setattr(quality, "OUT", str(tmp_path / "q"))
    monkeypatch.setattr(quality, "practice_windows", lambda: [])
    monkeypatch.setattr(quality, "recordings", lambda path=None: [])
    assert quality.main(["--config", str(cfg), "--day", "2026-12-19", "--write"]) == 0
    out = capsys.readouterr().out
    saved = (tmp_path / "q" / "2026-12-19.json").read_text()
    for text in (out, saved):
        assert "203.0.113" not in text and "198.51.100" not in text and "192.0.2" not in text
    assert "in-starts     2 (gen 1, ssh 1, other 0)" in out and "top: tcp/22 1, tcp/8080 1" in out
    assert json.loads(saved)["inbound_starts"] == 2
    assert quality.main(["--config", str(cfg), "--day", "2026-12-19"]) == 0          # read back from the file
    assert "in-starts     2" in capsys.readouterr().out
