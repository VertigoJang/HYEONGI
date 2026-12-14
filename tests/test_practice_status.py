"""`hyeongi practice status --exit-code`: a script that must not run during a
practice (a job on the collecting host, a traffic generator) asks with the exit
code. 0 = not in practice mode, 3 = practice mode, 2 = it cannot be told; the
caller treats anything but 0 as "do not run". Without the option the exit code
stays 0, as it was."""
import json

import pytest

from hyeongi import practice


@pytest.fixture
def state_file(monkeypatch, tmp_path):
    path = tmp_path / "practice.json"
    monkeypatch.setattr(practice, "STATE", str(path))
    return path


def test_not_in_practice_mode_is_0(state_file, capsys):
    assert practice.mode() == "off"
    assert practice.main(["status", "--exit-code"]) == 0
    assert "not in practice mode" in capsys.readouterr().out


def test_practice_mode_is_3(state_file, capsys):
    state_file.write_text(json.dumps({"start": "2026-12-14 23:31:43", "memo": "lab3", "targets": []}))
    assert practice.mode() == "on"
    assert practice.main(["status", "--exit-code"]) == practice.IN_PRACTICE == 3
    assert "practice mode since 2026-12-14 23:31:43 (lab3)" in capsys.readouterr().out


def test_without_the_option_the_exit_code_is_0_as_before(state_file, capsys):
    state_file.write_text(json.dumps({"start": "2026-12-14 23:31:43", "memo": ""}))
    assert practice.main(["status"]) == 0 and practice.main([]) == 0
    assert capsys.readouterr().out.count("practice mode since") == 2


@pytest.mark.parametrize("content", ["", "{not json", "[]", "{}", "null"])
def test_a_state_file_that_is_not_a_practice_state_cannot_be_told(state_file, capsys, content):
    state_file.write_text(content)
    assert practice.mode() == "unknown"
    assert practice.main(["status", "--exit-code"]) == practice.CANNOT_TELL == 2
    assert "cannot tell" in capsys.readouterr().out
    assert practice.main(["status"]) == 0                       # the plain form never fails


def test_a_state_file_that_cannot_be_opened_cannot_be_told(state_file, monkeypatch):
    state_file.write_text("{}")
    real = open

    def denied(path, *a, **kw):
        if str(path) == str(state_file):
            raise PermissionError(13, "Permission denied")
        return real(path, *a, **kw)
    monkeypatch.setattr("builtins.open", denied)
    assert practice.mode() == "unknown"
    assert practice.status(exit_code=True) == 2


def test_anything_else_after_status_is_refused(state_file, capsys):
    assert practice.main(["status", "--exitcode"]) == 2
    assert "not understood" in capsys.readouterr().err
