"""ml.make_dataset works out `part` and `dir` again for rows logged before rc46.

Those logs took `dir` from the source of each record, so the later pieces of
this host's own connections are marked "in" there."""
import csv
import sys

import pytest

pytest.importorskip("pandas")

from hyeongi.features import FEATURES   # noqa: E402
from ml import make_dataset             # noqa: E402

ME, SERVER, GUEST = "192.168.0.10", "203.0.113.7", "192.168.0.23"
OLD = ["ts_ms", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "net", "dir"]


def row(t, src, sport, dst, dport, recorded, syn=0, ack=0, packets=10, part=None, proto=6):
    """One logged record: t seconds, who sent its first packet, and what the log
    says about its direction (and part, for logs since rc46)."""
    r = dict.fromkeys(FEATURES, 0)
    r.update(ts_ms=t * 1000, src_ip=src, src_port=sport, dst_ip=dst, dst_port=dport, protocol=proto,
             net="home", dir=recorded, bidirectional_duration_ms=5000,
             src2dst_syn_packets=syn, src2dst_ack_packets=ack, src2dst_packets=packets)
    if part is not None:
        r["part"] = part
    return r


def write(path, rows, with_part=False):
    cols = OLD + (["part"] if with_part else []) + FEATURES
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, cols)
        w.writeheader()
        w.writerows(rows)


def build(monkeypatch, tmp_path, *more):
    out = tmp_path / "out.csv"
    monkeypatch.setattr(sys, "argv", ["make_dataset", "--flows", str(tmp_path / "flows-*.csv"),
                                      "--label", "0", "--out", str(out)] + list(more))
    make_dataset.main()
    with open(out, newline="", encoding="utf-8") as fh:
        return [(r["src_ip"], r["dst_port"], r["dir"], r["part"]) for r in csv.DictReader(fh)]


OLD_LOG = [
    row(0, ME, 50000, SERVER, 443, "out", syn=1, ack=9),          # my download starts
    row(120, SERVER, 443, ME, 50000, "in", ack=10),               # its next piece: the server spoke first
    row(130, GUEST, 51000, ME, 5900, "in", syn=1, ack=9),         # a guest connects to me
    row(250, ME, 5900, GUEST, 51000, "out", ack=10),              # its next piece: I spoke first
    row(300, SERVER, 443, ME, 50009, "in", ack=10),               # a piece of something older than the log
]


def test_older_rows_get_part_and_the_direction_of_who_started(monkeypatch, tmp_path):
    write(tmp_path / "flows-20261120-000000.csv", OLD_LOG)
    assert build(monkeypatch, tmp_path) == [
        (ME, "443", "out", "start"),
        (SERVER, "50000", "out", "cont"),       # was "in"
        (GUEST, "5900", "in", "start"),
        (ME, "51000", "in", "cont"),            # was "out"
        (SERVER, "50009", "", "mid"),           # was "in": nobody knows who started it
    ]


def test_every_row_keeps_its_input_file_and_its_time(monkeypatch, tmp_path):
    write(tmp_path / "flows-20261120-000000.csv", OLD_LOG[:2])
    write(tmp_path / "flows-20261120-000500.csv", OLD_LOG[2:3])
    build(monkeypatch, tmp_path)
    with open(tmp_path / "out.csv", newline="", encoding="utf-8") as fh:
        got = [(r["source"], float(r["first_ms"])) for r in csv.DictReader(fh)]
    assert got == [("flows-20261120-000000.csv", 0.0), ("flows-20261120-000000.csv", 120000.0),
                   ("flows-20261120-000500.csv", 130000.0)]


def test_no_replay_keeps_what_the_log_says(monkeypatch, tmp_path):
    write(tmp_path / "flows-20261120-000000.csv", OLD_LOG)
    got = build(monkeypatch, tmp_path, "--no-replay")
    assert [(d, p) for _, _, d, p in got] == [("out", ""), ("in", ""), ("in", ""), ("out", ""), ("in", "")]


def test_rows_that_have_a_part_keep_it(monkeypatch, tmp_path):
    write(tmp_path / "flows-20261201-000000.csv",
          [row(0, SERVER, 443, ME, 50000, "out", part="cont"), row(10, SERVER, 443, ME, 50001, "", part="mid")],
          with_part=True)
    assert [(d, p) for _, _, d, p in build(monkeypatch, tmp_path)] == [("out", "cont"), ("", "mid")]


def test_a_connection_is_followed_into_the_next_file(monkeypatch, tmp_path):
    write(tmp_path / "flows-20261120-000000.csv", [row(0, ME, 50000, SERVER, 443, "out", syn=1, ack=9)])
    write(tmp_path / "flows-20261120-000500.csv", [row(300, SERVER, 443, ME, 50000, "in")])
    assert [(d, p) for _, _, d, p in build(monkeypatch, tmp_path)] == [("out", "start"), ("out", "cont")]


def test_a_servers_answer_that_ends_in_rst_stays_my_connection(monkeypatch, tmp_path):
    answer = row(20, SERVER, 443, ME, 60214, "in", syn=1, ack=10, packets=12)   # SYN-ACK ... two RSTs without ACK
    answer.update(dst2src_packets=12)                                           # I sent 12 packets and no SYN
    write(tmp_path / "flows-20261120-000000.csv",
          [row(0, ME, 60214, SERVER, 443, "out", syn=1, ack=0, packets=1), answer])
    assert [(d, p) for _, _, d, p in build(monkeypatch, tmp_path)] == [("out", "start"), ("out", "cont")]


def test_a_probe_without_syn_in_an_older_log_is_a_start_from_outside(monkeypatch, tmp_path):
    write(tmp_path / "flows-20261120-000000.csv",
          [row(0, ME, 50000, SERVER, 443, "out", syn=1, ack=9),
           row(10, GUEST, 42001, ME, 81, "in", ack=0, packets=1),      # FIN, NULL or Xmas probe
           row(11, GUEST, 42000, ME, 80, "in", ack=1, packets=1)])     # ACK probe
    assert [(d, p) for _, _, d, p in build(monkeypatch, tmp_path)] == [("out", "start"), ("in", "start"), ("", "mid")]


def test_dir_in_keeps_only_connections_from_outside(monkeypatch, tmp_path):
    write(tmp_path / "flows-20261120-000000.csv", OLD_LOG)
    got = build(monkeypatch, tmp_path, "--dir", "in", "--part", "start")
    assert got == [(GUEST, "5900", "in", "start")]


# ---- whose addresses are this host's, when the input does not say ----------------
OTHER, SECOND, NEIGHBOUR, MDNS = "192.168.0.23", "172.20.10.4", "192.168.0.31", "224.0.0.251"


def unlabelled(tmp_path, rows):
    """A log from before rc37: no direction recorded."""
    write(tmp_path / "flows-20261113-000000.csv", rows)


def mine(n, start=0):
    """n connections of mine to n different servers."""
    return [row(start + i, ME, 50000 + i, "203.0.113.%d" % i, 443, "", syn=1, ack=9) for i in range(n)]


def test_the_address_neighbours_announce_to_is_not_mine(monkeypatch, tmp_path):
    """The mDNS group address is in more flows than any host. Taken for this host,
    it made every neighbour's announcement a connection from outside. Only flows
    between two real addresses say whose capture this is."""
    hello = [row(100 + i, NEIGHBOUR, 5353, MDNS, 5353, "", proto=17) for i in range(30)]
    unlabelled(tmp_path, hello + mine(10))
    got = build(monkeypatch, tmp_path)
    assert {d for src, _, d, _ in got if src == NEIGHBOUR} == {""}      # not "in"
    assert {d for src, _, d, _ in got if src == ME} == {"out"}


def test_an_address_i_used_briefly_is_still_mine(monkeypatch, tmp_path):
    """On another network for a moment: 3 connections among 200. Too few to be found
    by counting flows, but only this host talks TCP with several others."""
    brief = [row(500 + i, SECOND, 51000 + i, "198.51.100.%d" % i, 443, "", syn=1, ack=9) for i in range(3)]
    brief.append(row(600, SECOND, 52000, "198.51.100.9", 53, "", proto=17))
    unlabelled(tmp_path, mine(200) + brief)
    got = build(monkeypatch, tmp_path)
    assert {d for src, _, d, _ in got if src == SECOND} == {"out"}


def test_a_guest_who_connects_to_me_is_not_me(monkeypatch, tmp_path):
    guest = [row(300 + i, OTHER, 49494 + i, ME, 3389, "", syn=1, ack=9) for i in range(5)]
    unlabelled(tmp_path, mine(50) + guest)
    got = build(monkeypatch, tmp_path)
    assert {d for src, _, d, _ in got if src == OTHER} == {"in"}


def test_this_host_can_be_named(monkeypatch, tmp_path):
    """A capture of an attacker and a victim that never answers: both are in every
    flow, and counting picks the attacker. Named, the victim is this host."""
    scan = [row(i, OTHER, 40000 + i, ME, 20 + i, "", syn=1, ack=0, packets=1) for i in range(20)]
    unlabelled(tmp_path, scan)
    assert {d for _, _, d, _ in build(monkeypatch, tmp_path)} == {"out"}                       # the wrong end
    assert {d for _, _, d, _ in build(monkeypatch, tmp_path, "--this-host", ME)} == {"in"}


def many(tmp_path, name, n, first_port):
    write(tmp_path / name, [row(i, GUEST, 40000 + i, ME, first_port + i, "in", syn=1, packets=1, part="start")
                            for i in range(n)], with_part=True)


def test_max_per_source_keeps_at_most_that_many_rows_of_each_input(monkeypatch, tmp_path, capsys):
    many(tmp_path, "flows-20261212-000000.csv", 50, 1000)       # a scan: 50 probes
    many(tmp_path, "flows-20261213-000000.csv", 4, 2000)        # something small
    rows = build(monkeypatch, tmp_path, "--max-per-source", "10")
    ports = [int(r[1]) for r in rows]
    assert len([p for p in ports if p < 2000]) == 10            # the big input is cut down
    assert [p for p in ports if p >= 2000] == [2000, 2001, 2002, 2003]   # the small one is whole
    assert ports == sorted(ports)                               # and the rows stay in order
    assert "a random 10 of 50 by --max-per-source" in capsys.readouterr().out
    assert build(monkeypatch, tmp_path, "--max-per-source", "10") == rows   # the same rows again


def test_without_max_per_source_every_row_is_kept(monkeypatch, tmp_path):
    many(tmp_path, "flows-20261212-000000.csv", 50, 1000)
    assert len(build(monkeypatch, tmp_path)) == 50


class FakeStreamer:
    """Stands in for nfstream.NFStreamer: remembers how it was called."""
    calls = []

    def __init__(self, **kw):
        FakeStreamer.calls.append(kw)

    def to_pandas(self):
        import pandas as pd
        return pd.DataFrame([row(0, GUEST, 40000, ME, 22, "", syn=1, packets=5)]).drop(columns=["net", "dir"])


def from_pcap(monkeypatch, tmp_path, capsys, *more):
    import types
    FakeStreamer.calls = []
    monkeypatch.setitem(sys.modules, "nfstream", types.SimpleNamespace(NFStreamer=FakeStreamer))
    monkeypatch.setattr(sys, "argv", ["make_dataset", "--pcap", "lab.pcap", "--attacker-ip", GUEST,
                                      "--this-host", ME, "--out", str(tmp_path / "out.csv")] + list(more))
    make_dataset.main()
    return FakeStreamer.calls[0], capsys.readouterr().out


def test_a_pcap_is_cut_with_the_timeouts_of_the_live_detector(monkeypatch, tmp_path, capsys):
    from hyeongi.config import DEFAULTS
    call, out = from_pcap(monkeypatch, tmp_path, capsys)
    assert (call["idle_timeout"], call["active_timeout"]) == (DEFAULTS["ml"]["idle"], DEFAULTS["ml"]["active"]) == (15, 120)
    assert "idle 15 s, active 120 s" in out


def test_idle_and_active_can_be_given(monkeypatch, tmp_path, capsys):
    call, out = from_pcap(monkeypatch, tmp_path, capsys, "--idle", "30", "--active", "300")
    assert (call["idle_timeout"], call["active_timeout"]) == (30, 300)
    assert "idle 30 s, active 300 s" in out
