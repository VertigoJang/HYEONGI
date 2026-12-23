"""What runs beside the daemon on the collecting host is kept in the repository (rc79)."""
import os, py_compile, re, subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
C = os.path.join(ROOT, "packaging", "collector")
NAMES = ["autodeploy", "ef-probe", "suricata-update", "wifi-watchdog"]
BAD = re.compile(r"192\.168\.|\b100\.(?!64\.0\.0)\d+\.\d+\.\d+|([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}|BEGIN [A-Z ]*PRIVATE|ntfy")


def test_every_timer_has_its_unit_and_its_script_and_they_parse(tmp_path):
    for n in NAMES + ["quality"]:
        for end in (".service", ".timer"):
            assert os.path.isfile(os.path.join(C, "systemd", "hy-" + n + end)), n + end
    for n in NAMES:
        assert subprocess.run(["bash", "-n", os.path.join(C, "sbin", "hy-" + n)]).returncode == 0, n
    for p in ("bin/hy-gen-https", "bin/hy-gen-udp", "client/hy-gen.py"):
        py_compile.compile(os.path.join(C, p), cfile=str(tmp_path / "x.pyc"), doraise=True)


def test_no_home_address_key_or_notification_setting_is_in_the_copies():
    seen = 0
    for d, _, names in os.walk(C):
        for n in names:
            with open(os.path.join(d, n), encoding="utf-8") as f:
                assert not BAD.search(f.read()), n
            seen += 1
    assert seen == 26
    for n in ("update_bench.sh", "update_summary.py"):
        with open(os.path.join(ROOT, "benchmark", n), encoding="utf-8") as f:
            assert "192.168." not in f.read(), n


def test_the_deploy_script_can_be_held_tests_first_and_rolls_back():
    with open(os.path.join(C, "sbin", "hy-autodeploy"), encoding="utf-8") as f:
        t = f.read()
    assert "hy-autodeploy.hold" in t and "pytest" in t and "--ff-only" in t and "ROLLED BACK" in t
    assert t.index("pytest") < t.index("--ff-only") < t.index("ROLLED BACK")
