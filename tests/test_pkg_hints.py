"""need_cmd (packaging/lib/common.sh) names an install command that exists.

Suricata is not in Arch's own repositories: `pacman -S suricata` fails there, or
installs an old package of the same name from a third-party repository."""
import os
import shutil
import subprocess

import pytest

BASH = shutil.which("bash")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
pytestmark = pytest.mark.skipif(BASH is None, reason="needs bash")


def hint(family, package):
    script = ('. "%s/packaging/lib/common.sh"\n'
              'distro_family() { echo %s; }\n'
              'distro_id() { echo %s; }\n'
              'need_cmd hyeongi-no-such-command %s\n' % (ROOT, family, family, package))
    done = subprocess.run([BASH, "-c", script], capture_output=True, text=True)
    assert done.returncode == 1
    return done.stderr


def test_suricata_on_arch_is_the_aur_package():
    err = hint("arch", "suricata")
    assert "yay -S aur/suricata" in err
    assert "pacman" not in err


def test_suricata_elsewhere_is_the_distro_package():
    assert "sudo apt-get install -y suricata" in hint("debian", "suricata")
    assert "sudo zypper install -y suricata" in hint("suse", "suricata")


def test_other_packages_on_arch_still_use_pacman():
    assert "sudo pacman -S --needed tcpdump" in hint("arch", "tcpdump")
