"""ml.make_dataset --exclude-windows leaves out the rows of listed stretches of time.

On 2026-12-13 and 2026-12-16 the collecting host could not deliver packets
marked EF for about half an hour each, until a reboot: every SSH connection to
it hung after the greeting. Those rows are no attack, and no ordinary traffic
either. The same goes for the minutes in which somebody probed the host by hand."""
import sys
from datetime import datetime

import pytest

pytest.importorskip("pandas")

from ml import make_dataset                                     # noqa: E402
from tests.test_make_dataset import GUEST, ME, OLD_LOG, SERVER, build, write   # noqa: E402


def windows_file(tmp_path, text):
    path = tmp_path / "windows.txt"
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_a_time_with_an_offset_is_that_moment_and_without_one_local_time():
    assert make_dataset.when_ms("1970-01-01T00:02:00Z") == 120000
    assert make_dataset.when_ms("1970-01-01 09:02:00+09:00") == 120000
    assert make_dataset.when_ms("1970-01-01T09:02:00+0900") == 120000
    assert make_dataset.when_ms("1970-01-01 00:02:00.500Z") == 120500
    assert make_dataset.when_ms("2026-12-13 20:30") == datetime(2026, 12, 13, 20, 30).timestamp() * 1000


def test_a_windows_file_is_start_end_and_why(tmp_path):
    path = windows_file(tmp_path, "# faults of the mini PC\n\n"
                                  "1970-01-01T00:02:00Z  1970-01-01T00:02:11Z  EF packets not delivered  # seen in eve.json\n"
                                  "   1970-01-01 09:05:00+09:00 1970-01-01 09:05:00+09:00\n")
    assert make_dataset.read_windows(path) == [
        (120000, 131000, "1970-01-01T00:02:00Z 1970-01-01T00:02:11Z EF packets not delivered"),
        (300000, 300000, "1970-01-01 09:05:00+09:00 1970-01-01 09:05:00+09:00")]


@pytest.mark.parametrize("line, says", [("1970-01-01T00:02:00Z only one time", "a start and an end"),
                                        ("1970-01-01T00:03:00Z 1970-01-01T00:02:00Z", "ends before it starts"),
                                        ("1970-13-01T00:00:00Z 1970-01-01T00:02:00Z", "month")])
def test_a_line_that_cannot_be_read_is_named(tmp_path, line, says):
    path = windows_file(tmp_path, "# ok\n" + line + "\n")
    with pytest.raises(ValueError) as e:
        make_dataset.read_windows(path)
    assert f"{path}:2:" in str(e.value) and says in str(e.value)


def test_rows_in_a_window_are_left_out_and_counted(monkeypatch, tmp_path, capsys):
    write(tmp_path / "flows-20261120-000000.csv", OLD_LOG)      # rows at 0, 120, 130, 250 and 300 s, 5 s long
    path = windows_file(tmp_path, "1970-01-01T00:02:00Z 1970-01-01T00:02:11Z the fault\n"
                                  "1970-01-01T01:00:00Z 1970-01-01T02:00:00Z nothing was logged then\n")
    assert build(monkeypatch, tmp_path, "--exclude-windows", path) == [
        (ME, "443", "out", "start"),
        (ME, "51000", "in", "cont"),
        (SERVER, "50009", "", "mid")]
    said = capsys.readouterr().out
    assert "(2 rows in excluded time windows left out)" in said
    assert "     2  1970-01-01T00:02:00Z 1970-01-01T00:02:11Z the fault" in said
    assert "     0  1970-01-01T01:00:00Z 1970-01-01T02:00:00Z nothing was logged then   <- no row in this window" in said


def test_a_row_that_only_overlaps_a_window_is_left_out_too(monkeypatch, tmp_path):
    write(tmp_path / "flows-20261120-000000.csv", OLD_LOG)      # the first row: packets from 0 to 5 s
    path = windows_file(tmp_path, "1970-01-01T00:00:03Z 1970-01-01T00:00:04Z\n")
    assert (ME, "443", "out", "start") not in build(monkeypatch, tmp_path, "--exclude-windows", path)
    path = windows_file(tmp_path, "1970-01-01T00:00:06Z 1970-01-01T00:00:07Z\n")
    assert (ME, "443", "out", "start") in build(monkeypatch, tmp_path, "--exclude-windows", path)


def test_windows_are_counted_on_the_rows_the_other_filters_keep(monkeypatch, tmp_path, capsys):
    write(tmp_path / "flows-20261120-000000.csv", OLD_LOG)
    path = windows_file(tmp_path, "1970-01-01T00:00:00Z 1970-01-01T00:10:00Z all of it\n")
    assert build(monkeypatch, tmp_path, "--dir", "in", "--exclude-windows", path) == []
    assert "     2  1970-01-01T00:00:00Z 1970-01-01T00:10:00Z all of it" in capsys.readouterr().out


def test_without_the_option_nothing_changes(monkeypatch, tmp_path, capsys):
    write(tmp_path / "flows-20261120-000000.csv", OLD_LOG)
    assert len(build(monkeypatch, tmp_path)) == 5
    assert "excluded time windows" not in capsys.readouterr().out


def test_a_bad_windows_file_stops_before_anything_is_written(monkeypatch, tmp_path, capsys):
    write(tmp_path / "flows-20261120-000000.csv", OLD_LOG)
    path = windows_file(tmp_path, "not a window\n")
    with pytest.raises(SystemExit):
        build(monkeypatch, tmp_path, "--exclude-windows", path)
    assert "--exclude-windows:" in capsys.readouterr().err and not (tmp_path / "out.csv").exists()
    monkeypatch.setattr(sys, "argv", ["make_dataset", "--flows", str(tmp_path / "flows-*.csv"),
                                      "--exclude-windows", str(tmp_path / "missing.txt")])
    with pytest.raises(SystemExit):
        make_dataset.main()
