"""The name people see is Pyraspis; what runs keeps the name HYEONGI (rc75)."""
import os, subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TAGLINE = "AI Firewall for Your Host: Detect, Block, Review"


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def test_the_app_and_the_menu_entries_say_pyraspis():
    gui = read("hyeongi", "gui.py")
    assert 'self.setWindowTitle("Pyraspis")' in gui and 'QLabel("Pyraspis")' in gui
    assert gui.count("HYEONGI") == 2          # the docstring and the application name
    assert "\nName=Pyraspis\n" in read("packaging", "hyeongi.desktop")
    assert "\nName=Pyraspis (terminal)\n" in read("packaging", "hyeongi-terminal.desktop")


def test_the_banner_is_the_same_in_the_file_the_launcher_and_the_picture_script():
    lines = read("assets", "hyeongi-banner.txt").splitlines()
    assert len(lines) == 7 and lines[6].strip() == TAGLINE and max(map(len, lines[:6])) == 61
    for text in (read("bin", "hyeongi"), read("assets", "make_banner.py")):
        assert all(l[1:] in text for l in lines)


def test_pyraspis_is_the_same_command_as_hyeongi():
    out = [subprocess.run(["bash", os.path.join(ROOT, "bin", n), "help"], capture_output=True, text=True,
                          env=dict(os.environ, NO_COLOR="1")) for n in ("pyraspis", "hyeongi")]
    assert out[0].returncode == 0 and out[0].stdout == out[1].stdout and "pyraspis <command>" in out[0].stdout


def test_the_report_heading_and_the_menu_say_pyraspis():
    from hyeongi import triage
    assert [triage.TEXT[k]["title"] for k in ("Korean", "English")] == ["# Pyraspis 검토 보고서", "# Pyraspis triage report"]
    menu = subprocess.run(["bash", os.path.join(ROOT, "bin", "hyeongi"), "help"], capture_output=True, text=True,
                          env=dict(os.environ, NO_COLOR="1")).stdout
    assert "turn every Pyraspis service on / off" in menu and "stop Pyraspis fully for practice" in menu
    assert menu.count("HYEONGI") == 1


def test_what_runs_keeps_the_old_name():
    assert os.path.exists(os.path.join(ROOT, "packaging", "hyeongid.service"))
    assert os.path.isdir(os.path.join(ROOT, "hyeongi")) and not os.path.exists(os.path.join(ROOT, "pyraspis"))
    assert "/etc/hyeongi/hyeongi.yaml" in read("hyeongi", "config.py")
