"""`hyeongi practice record`: a practice is recorded as attack data only while
practice mode is on, never on an interface HYEONGI watches, and with a note that
says who attacked whom."""
import json
import os
import struct

import pytest

from hyeongi import config, practice, practicerec

ON = {"start": "2026-12-02 10:00:00", "start_epoch": 1.0, "memo": "final exam practice"}


def pcap(path, packets):
    with open(path, "wb") as f:
        f.write(b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiIII", 2, 4, 0, 0, 128, 1))
        for i in range(packets):
            f.write(struct.pack("<IIII", 1000 + i, 0, 60, 60) + b"\0" * 60)


@pytest.fixture
def rec(monkeypatch, tmp_path):
    """A data directory of its own, a config that watches wlan0, and a stand-in for tcpdump
    that writes a capture of 5 packets and stays "alive" until it is interrupted."""
    conf = tmp_path / "hyeongi.yaml"
    conf.write_text("ml:\n  iface: wlan0\nxdp:\n  iface: wlan0\n")
    alive, launched = set(), []

    def launch(iface, path):
        pcap(path, 5)
        launched.append((iface, path))
        alive.add(4242)
        return 4242

    monkeypatch.setattr(config, "DEFAULT_PATH", str(conf))
    monkeypatch.setattr(practicerec, "DIR", str(tmp_path / "attack"))
    monkeypatch.setattr(practicerec, "RUNNING", str(tmp_path / "practice-record.json"))
    monkeypatch.setattr(practicerec, "_iface_exists", lambda iface: iface in ("wlan0", "vboxnet0"))
    monkeypatch.setattr(practicerec, "_alive", lambda pid: pid in alive)
    monkeypatch.setattr(practicerec, "_launch", launch)
    monkeypatch.setattr(practicerec, "_interrupt", alive.discard)
    monkeypatch.setattr(practicerec.shutil, "which", lambda tool: "/usr/bin/" + tool)
    rec_start = lambda *a, **kw: practicerec.start(*a, sleep=lambda s: None, **kw)
    rec_start.launched, rec_start.dir = launched, tmp_path / "attack"
    return rec_start


def refused(call, *a, **kw):
    with pytest.raises(practicerec.Refused) as e:
        call(*a, **kw)
    return str(e.value)


def test_only_while_practice_mode_is_on(rec):
    assert "practice mode is off" in refused(rec, "nmap-syn", "vboxnet0", practice_state=None)
    assert rec.launched == []


def test_an_interface_hyeongi_watches_is_refused(rec):
    assert "HYEONGI watches" in refused(rec, "nmap-syn", "wlan0", practice_state=ON)
    assert rec.launched == []
    assert rec("nmap-syn", "wlan0", allow_watched=True, practice_state=ON) == 0     # said on purpose


def test_names_interfaces_and_addresses_are_checked(rec):
    assert "NAME" in refused(rec, "../etc", "vboxnet0", practice_state=ON)
    assert "NAME" in refused(rec, "stop", "vboxnet0", practice_state=ON)
    assert "no interface" in refused(rec, "nmap-syn", "eth9", practice_state=ON)
    assert "which interface" in refused(rec, "nmap-syn", None, practice_state=ON)
    with pytest.raises(ValueError):
        rec("nmap-syn", "vboxnet0", attacker="not-an-address", practice_state=ON)
    assert rec.launched == []


def test_a_recording_leaves_a_capture_and_a_note(rec, capsys):
    assert rec("sqli-dvwa", "vboxnet0", "192.168.56.1", ["192.168.56.101"], practice_state=ON) == 0
    assert "already recording sqli-dvwa" in refused(rec, "nmap-syn", "vboxnet0", practice_state=ON)
    assert practicerec.stop(sleep=lambda s: None) == 0
    notes = sorted(p for p in os.listdir(rec.dir) if p.endswith(".json"))
    assert len(notes) == 1 and notes[0].endswith("-sqli-dvwa.json")
    with open(rec.dir / notes[0], encoding="utf-8") as f:
        note = json.load(f)
    assert note["name"] == "sqli-dvwa" and note["iface"] == "vboxnet0" and note["packets"] == 5
    assert note["attacker"] == "192.168.56.1" and note["victims"] == ["192.168.56.101"]
    assert note["practice"] == "final exam practice" and note["snaplen"] == 128 and "pid" not in note
    assert os.path.exists(note["pcap"]) and not os.path.exists(practicerec.RUNNING)
    said = capsys.readouterr().out
    assert "recorded sqli-dvwa: 5 packets" in said
    assert "--attacker-ip 192.168.56.1 --this-host 192.168.56.101 --dir in --part start --out" in said
    assert practicerec.running() is None and practicerec.stop(quiet=True) == 0      # nothing left to stop


def test_a_recording_without_addresses_says_what_is_missing(rec, capsys):
    rec("nmap-syn", "vboxnet0", practice_state=ON)
    assert "no --attacker / --victim given" in capsys.readouterr().out
    practicerec.stop(sleep=lambda s: None)
    assert "make_dataset" not in capsys.readouterr().out


def test_records_lists_what_was_recorded(rec, capsys):
    assert practicerec.records() == 0
    assert "no recordings yet" in capsys.readouterr().out
    rec("nmap-fin", "vboxnet0", "192.168.56.1", ["192.168.56.101"], practice_state=ON)
    practicerec.stop(sleep=lambda s: None)
    capsys.readouterr()
    practicerec.records()
    said = capsys.readouterr().out
    assert "nmap-fin" in said and "192.168.56.1 -> 192.168.56.101" in said and "1 recordings" in said


def test_the_command_line(rec, monkeypatch, capsys):
    monkeypatch.setattr(practice, "state", lambda: ON)
    monkeypatch.setattr(practice.os, "geteuid", lambda: 0)
    monkeypatch.setattr(practicerec.time, "sleep", lambda s: None)
    assert practice.main(["record", "hydra-ssh", "-i", "vboxnet0", "--attacker", "192.168.56.1",
                          "--victim", "192.168.56.101"]) == 0
    assert practice.main(["record", "x", "-i", "wlan0"]) == 2                       # refused, with the reason
    assert "HYEONGI watches" in capsys.readouterr().err
    assert practice.main(["record", "stop"]) == 0
    assert practice.main(["records"]) == 0
    monkeypatch.setattr(practice.os, "geteuid", lambda: 1000)
    assert practice.main(["record", "y", "-i", "vboxnet0"]) == 2
    assert "needs root" in capsys.readouterr().err


def test_a_capture_that_is_not_one_is_not_counted(tmp_path):
    p = tmp_path / "x.pcap"
    p.write_bytes(b"not a capture")
    assert practicerec.count_packets(str(p)) is None
    pcap(p, 3)
    assert practicerec.count_packets(str(p)) == 3
    assert practicerec.count_packets(str(tmp_path / "missing.pcap")) is None


def test_the_interfaces_the_app_offers(rec):
    c = config.load(config.DEFAULT_PATH)
    assert practicerec.interfaces(c, ["lo", "wlan0", "vboxnet0", "virbr-meta3"]) == ["vboxnet0", "virbr-meta3"]
    assert practicerec.interfaces(c, ["lo", "wlan0"]) == []         # nothing but the watched one: no lab is up


def test_this_hosts_address_on_the_lab_network():
    class Out:
        def __init__(self, text):
            self.stdout = text

    assert practicerec.own_ipv4("vboxnet0", lambda *a, **k: Out("vboxnet0  UP  192.168.56.1/24 \n")) == "192.168.56.1"
    assert practicerec.own_ipv4("vboxnet0", lambda *a, **k: Out("vboxnet0  DOWN \n")) == ""
    assert practicerec.own_ipv4("nope", lambda *a, **k: Out("")) == ""


def test_looking_needs_no_root_recording_does(rec, monkeypatch, capsys):
    from hyeongi import ctl
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(practice, "state", lambda: None)
    for args in (["practice"], ["practice", "status"], ["practice", "records"]):
        with pytest.raises(SystemExit) as e:
            ctl.main(args)
        assert e.value.code == 0, args
    assert "no recordings yet" in capsys.readouterr().out
    for args in (["practice", "record", "x", "-i", "vboxnet0"], ["practice", "record", "stop"], ["practice", "end"]):
        with pytest.raises(SystemExit) as e:
            ctl.main(args)
        assert e.value.code not in (0, None), args
    assert "needs root" in capsys.readouterr().err
