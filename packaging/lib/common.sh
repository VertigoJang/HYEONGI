# shellcheck shell=bash
# Shared helpers for HYEONGI's Linux installers: distro detection, package-name
# hints, AppArmor/SELinux handling. Sourced, not executed.

# --- distro family -------------------------------------------------------------
# rhel (RHEL/Rocky/Alma/Fedora/CentOS), debian (Debian/Ubuntu/Mint...),
# arch (Arch/Manjaro/EndeavourOS), suse (openSUSE/SLES), or unknown.
distro_family() {
  local id="" like=""
  if [[ -r /etc/os-release ]]; then
    id="$(. /etc/os-release; echo "${ID:-}")"
    like="$(. /etc/os-release; echo "${ID_LIKE:-}")"
  fi
  case " $id $like " in
    *" rhel "*|*" fedora "*|*" centos "*|*" rocky "*|*" almalinux "*) echo rhel ;;
    *" debian "*|*" ubuntu "*) echo debian ;;
    *" arch "*) echo arch ;;
    *" suse "*|*" opensuse "*|*" sles "*|*opensuse*) echo suse ;;
    *) echo unknown ;;
  esac
}

distro_id() { [[ -r /etc/os-release ]] && (. /etc/os-release; echo "${ID:-unknown}") || echo unknown; }

# install command prefix for the family
pkg_install_cmd() {
  case "$(distro_family)" in
    rhel)   echo "sudo dnf install -y" ;;
    debian) echo "sudo apt-get install -y" ;;
    arch)   echo "sudo pacman -S --needed" ;;
    suse)   echo "sudo zypper install -y" ;;
    *)      echo "install with your package manager:" ;;
  esac
}

# logical name -> package name(s) for this distro
pkg_name() {
  local fam id; fam="$(distro_family)"; id="$(distro_id)"
  case "$1:$fam" in
    pyyaml:rhel)      echo python3-pyyaml ;;
    pyyaml:debian)    echo python3-yaml ;;
    pyyaml:arch)      echo python-yaml ;;
    pyyaml:suse)      echo python3-PyYAML ;;
    bpftool:debian)   if [[ " $id $(. /etc/os-release 2>/dev/null; echo "${ID_LIKE:-}") " == *" ubuntu "* ]]; then echo "linux-tools-common linux-tools-$(uname -r)"; else echo bpftool; fi ;;
    bpftool:arch)     echo bpf ;;
    libbpf:rhel|libbpf:suse) echo libbpf-devel ;;
    libbpf:debian)    echo libbpf-dev ;;
    libbpf:arch)      echo libbpf ;;
    semanage:*)       echo policycoreutils-python-utils ;;
    mergecap:rhel|mergecap:arch) echo wireshark-cli ;;
    mergecap:debian)  echo wireshark-common ;;
    mergecap:suse)    echo wireshark ;;
    *)                echo "$1" ;;   # tcpdump, nftables, clang, suricata ... same name
  esac
}

# print "missing X -> <install command>" and exit unless the command exists
# hyeongi-ids (Snort) installed but not running: is that on purpose?
#   $1 = output of `systemctl is-enabled hyeongi-ids`,  $2 = the configured alert file
# use-suricata.sh disables the unit and leaves the file; alerts then come from
# Suricata's eve.json. A unit that is still enabled, or whose alert file is the one
# Snort writes, should be running.
ids_unit_off_on_purpose() {
  [[ "$1" == disabled && "$2" != /var/log/hyeongi/snort/* ]]
}

need_cmd() {   # need_cmd <command> <logical package name>
  command -v "$1" >/dev/null 2>&1 && return 0
  if [[ "$2" == suricata && "$(distro_family)" == arch ]]; then
    # not in Arch's official repositories; pacman would answer "target not found",
    # or take an old package of the same name from another repository (BlackArch)
    echo "missing '$1'  ->  Suricata is in the AUR, not in Arch's repositories:  yay -S aur/suricata" >&2
    echo "  (keep the aur/ prefix: a third-party repository such as BlackArch may carry an older 'suricata')" >&2
    echo "  then follow docs/linux.md (interface, suricata-update, enable the service)" >&2
    exit 1
  fi
  echo "missing '$1'  ->  $(pkg_install_cmd) $(pkg_name "$2")" >&2
  [[ "$2" == libbpf && "$(distro_family)" == rhel ]] && \
    echo "  (RHEL: libbpf-devel is in the CodeReady Builder repo)" >&2
  exit 1
}

# hint for pip on distros that mark the system Python as externally managed (PEP 668)
pip_hint() {   # pip_hint <packages...>
  if compgen -G "/usr/lib/python3*/EXTERNALLY-MANAGED" >/dev/null; then
    echo "sudo pip install --break-system-packages $*"
  else
    echo "sudo pip install $*"
  fi
}

# --- mandatory access control ------------------------------------------------------
selinux_on() { command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; }

apparmor_on() {
  [[ -r /sys/module/apparmor/parameters/enabled ]] && \
    [[ "$(cat /sys/module/apparmor/parameters/enabled)" == Y ]]
}

# Let an AppArmor-confined tcpdump write into DIR (Ubuntu/Debian/openSUSE ship a
# tcpdump profile). Adds rules to the profile's local override file only.
apparmor_allow_tcpdump() {   # apparmor_allow_tcpdump <dir>
  apparmor_on || return 0
  local dir="$1" prof local_file
  for prof in /etc/apparmor.d/usr.bin.tcpdump /etc/apparmor.d/usr.sbin.tcpdump; do
    [[ -f "$prof" ]] || continue
    local_file="/etc/apparmor.d/local/$(basename "$prof")"
    if ! grep -q "local/$(basename "$prof")" "$prof"; then
      echo "[!] AppArmor: $prof has no local override include; tcpdump may be denied writing to $dir" >&2
      echo "    put it in complain mode if capture fails:  sudo aa-complain $prof" >&2
      continue
    fi
    mkdir -p /etc/apparmor.d/local
    touch "$local_file"
    if ! grep -qF "$dir/** rwk," "$local_file"; then
      printf '# added by HYEONGI install-capture.sh\n%s/ r,\n%s/** rwk,\n' "$dir" "$dir" >> "$local_file"
    fi
    apparmor_parser -r "$prof" && echo "[+] AppArmor: tcpdump may write to $dir ($local_file)"
  done
}

nologin_shell() { command -v nologin 2>/dev/null || echo /bin/false; }

# --- practice mode -------------------------------------------------------------
# `hyeongi practice start` stops every service and turns its start at boot off.
# An installer run meanwhile must not bring one back.
PRACTICE_STATE=/var/lib/hyeongi/practice.json
practice_on() { [[ -e "$PRACTICE_STATE" ]]; }

# enable_and_restart UNIT: the last step of an installer. In practice mode the
# unit is installed and nothing else; `hyeongi practice end` starts what ran before.
enable_and_restart() {
  if practice_on; then
    echo "[=] practice mode is on: $1 is installed, but not enabled or started."
    echo "    'sudo hyeongi practice end' brings back what ran before; a unit that is new: sudo systemctl enable --now $1"
    return 0
  fi
  systemctl enable "$1" >/dev/null 2>&1
  systemctl restart "$1"
}

# restart_unit UNIT: after a config change. Nothing in practice mode.
restart_unit() {
  if practice_on; then
    return 0
  fi
  systemctl restart "$1" 2>/dev/null || true
}
