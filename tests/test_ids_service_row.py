"""The app, `hyeongi stats`, `hyeongi services` and `hyeongi start` name the IDS
that is really there.

hyeongi-ids is the unit of the Snort 3 that HYEONGI runs itself. A host whose
alerts come from Suricata has no such unit; the lists said "hyeongi-ids: not
installed" there and nothing of the Suricata that was running. Now such a host
shows suricata with its state and what it is; a host with neither still shows
hyeongi-ids as not installed."""
import pytest

from hyeongi import ctl, status


@pytest.fixture
def host(monkeypatch, tmp_path):
    """A Linux host: which unit files exist, and what systemctl answers."""
    h = {"files": {"hyeongid", "hyeongi-xdp", "hyeongi-capture"}, "known": {"suricata"},
         "active": {"hyeongid": "active", "hyeongi-xdp": "active", "hyeongi-capture": "inactive",
                    "suricata": "active"},
         "alert_file": "/var/log/suricata/eve.json"}
    real = status.os.path.exists

    def exists(path):
        if path.startswith("/etc/systemd/system/"):
            return path[len("/etc/systemd/system/"):-len(".service")] in h["files"]
        return real(path)

    def systemctl(*args):
        unit = args[1]
        if args[0] == "is-enabled":
            return "enabled" if unit in h["files"] | h["known"] else "not-found"
        return h["active"].get(unit, "inactive")

    monkeypatch.setattr(status, "WINDOWS", False)
    monkeypatch.setattr(status.os.path, "exists", exists)
    monkeypatch.setattr(status, "_systemctl", systemctl)
    from hyeongi import config
    monkeypatch.setattr(config, "load", lambda path=None: {"ids": {"alert_file": h["alert_file"]}})
    return h


def test_a_suricata_host_shows_suricata_in_place_of_hyeongi_ids(host):
    assert status.ids_unit() == "suricata"
    s = status.service_states()
    assert list(s) == ["hyeongid", "suricata", "hyeongi-xdp", "hyeongi-capture"]
    assert s["suricata"] == "active" and "hyeongi-ids" not in s


def test_a_snort_host_shows_hyeongi_ids_as_before(host):
    host["files"].add("hyeongi-ids")
    host["active"]["hyeongi-ids"] = "active"
    host["alert_file"] = "/var/log/hyeongi/snort/alert_json.txt"
    assert status.ids_unit() == "hyeongi-ids"
    s = status.service_states()
    assert list(s) == ["hyeongid", "hyeongi-ids", "hyeongi-xdp", "hyeongi-capture"]
    assert s["hyeongi-ids"] == "active"


def test_the_unit_wins_over_the_alert_file_while_it_is_installed(host):
    host["files"].add("hyeongi-ids")          # use-suricata.sh disables the unit and leaves the file
    assert status.ids_unit() == "hyeongi-ids"


def test_neither_snort_unit_nor_eve_json_is_still_not_installed(host):
    host["alert_file"] = "/var/log/hyeongi/snort/alert_json.txt"
    assert status.ids_unit() is None
    assert status.service_states()["hyeongi-ids"] == "missing"


def test_suricata_configured_but_not_installed_is_said_so(host):
    host["known"].clear()
    assert status.service_states()["suricata"] == "missing"


def test_suricata_stopped_is_said_so(host):
    host["active"]["suricata"] = "inactive"
    assert status.service_states()["suricata"] == "inactive"


def test_a_config_that_cannot_be_read_does_not_break_the_list(host, monkeypatch):
    from hyeongi import config

    def broken(path=None):
        raise OSError("no config")
    monkeypatch.setattr(config, "load", broken)
    assert status.ids_unit() is None
    assert status.service_states()["hyeongi-ids"] == "missing"


def test_the_line_says_what_suricata_is(host):
    lines = status.service_lines(status.service_states())
    sur = [l for l in lines if "suricata" in l]
    assert len(sur) == 1 and "실행 중" in sur[0] and "실습 모드와 전체 중단에도 계속 실행" in sur[0]
    assert all("(" not in l for l in lines if "suricata" not in l)


def test_services_and_ids_unit_options(host, capsys):
    assert status.main(["--ids-unit"]) == 0
    assert capsys.readouterr().out.strip() == "suricata"
    assert status.main(["--services"]) == 0
    out = capsys.readouterr().out
    assert "suricata" in out and "hyeongi-ids" not in out and "hyeongi-capture" in out


def test_no_ids_unit_prints_an_empty_line(host, capsys):
    host["alert_file"] = ""
    assert status.main(["--ids-unit"]) == 0
    assert capsys.readouterr().out.strip() == ""


STATES = {"hyeongid": "active", "hyeongi-ids": "not installed", "hyeongi-xdp": "active",
          "hyeongi-capture": "active"}


def test_start_names_the_other_ids_in_place_of_not_installed():
    out = ctl.start_report(STATES, None, ("suricata", "active"))
    assert "    IDS: suricata is active (not HYEONGI's: start and stop leave it as it is)" in out
    assert "hyeongi-ids not installed" not in out


def test_start_without_another_ids_says_not_installed_as_before():
    assert "    hyeongi-ids not installed" in ctl.start_report(STATES, None)


def test_the_terminal_front_end_asks_the_same_list():
    import os
    text = open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "bin", "hyeongi"),
                encoding="utf-8").read()
    assert "python3 -m hyeongi.status --services" in text
    assert "python3 -m hyeongi.status --ids-unit" in text
    assert "journalctl -fu hyeongid -u hyeongi-ids" not in text
