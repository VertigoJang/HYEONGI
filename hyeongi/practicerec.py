"""Recording an attack practice, so that it can be used as attack data later.

  hyeongi practice record NAME -i IFACE [--attacker IP] [--victim IP ...]
  hyeongi practice record stop
  hyeongi practice records

Only while practice mode is on: then HYEONGI itself is stopped and collects
nothing, and what is recorded here is kept apart from the benign data, in
<data>/attack/. A recording is the packet headers on IFACE (tcpdump, the first
128 bytes of each packet, like hyeongi-capture) and a note next to it: the name
of the attack, the interface, when, and who attacked whom. The note is what
labelling needs later (ml.make_dataset --attacker-ip / --this-host).

The interfaces HYEONGI watches (config: ml.iface, xdp.iface) are refused: they
carry this host's ordinary traffic and that of its neighbours, which is not
attack data. Record on the interface of the lab (a host-only or virtual
network); --allow-watched overrides.
"""
import glob, ipaddress, json, os, re, shutil, signal, struct, subprocess, time

import hyeongi
from hyeongi import config
from hyeongi.collect import DATA

DIR = os.path.join(DATA, "attack")
RUNNING = os.path.join(DATA, "practice-record.json")
SNAPLEN = 128
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,39}$")
PCAP_MAGIC = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}


class Refused(Exception):
    pass


def watched(c):
    """The interfaces HYEONGI itself watches."""
    return {str(c.get(k, {}).get("iface")) for k in ("ml", "xdp") if c.get(k, {}).get("iface")}


def _iface_exists(iface):
    return os.path.isdir(os.path.join("/sys/class/net", iface))


def interfaces(c, names=None):
    """Interfaces a practice can be recorded on: all but the loopback and the
    ones HYEONGI watches. names: for tests; else what /sys/class/net lists."""
    if names is None:
        try:
            names = os.listdir("/sys/class/net")
        except OSError:
            names = []
    skip = watched(c) | {"lo"}
    return sorted(n for n in names if n not in skip)


def own_ipv4(iface, run=subprocess.run):
    """This host's IPv4 address on an interface ("" if it has none): in a lab on a
    host-only network that is the attacker's address."""
    try:
        out = run(["ip", "-4", "-br", "addr", "show", "dev", iface], capture_output=True, text=True).stdout
    except OSError:
        return ""
    for word in out.split()[2:]:
        try:
            return str(ipaddress.ip_interface(word).ip)
        except ValueError:
            continue
    return ""


def _alive(pid):
    try:
        with open(f"/proc/{pid}/comm", encoding="utf-8") as f:
            return f.read().strip() == "tcpdump"
    except OSError:
        return False


def _launch(iface, path):
    p = subprocess.Popen(["tcpdump", "-i", iface, "-Z", "root", "-s", str(SNAPLEN), "-w", path],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    return p.pid


def _interrupt(pid):
    os.kill(pid, signal.SIGINT)


def count_packets(path):
    """Packets in a classic pcap file; None if it is not one."""
    try:
        with open(path, "rb") as f:
            head = f.read(24)
            end = PCAP_MAGIC.get(head[:4])
            if len(head) < 24 or end is None:
                return None
            n = 0
            while True:
                rec = f.read(16)
                if len(rec) < 16:
                    return n
                f.seek(struct.unpack(end + "IIII", rec)[2], 1)
                n += 1
    except OSError:
        return None


def running():
    """The note of the recording that is going on, or None."""
    try:
        with open(RUNNING, encoding="utf-8") as f:
            note = json.load(f)
    except (OSError, ValueError):
        return None
    return note if _alive(note.get("pid", 0)) else None


def _write(path, note):
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(note, f, ensure_ascii=False, indent=1)
        f.write("\n")
    os.replace(path + ".tmp", path)


def start(name, iface, attacker=None, victims=(), allow_watched=False, practice_state=None, sleep=time.sleep):
    if config.WINDOWS:
        raise Refused("recording a practice is not available on Windows")
    if practice_state is None:
        raise Refused("practice mode is off: a practice is recorded only while HYEONGI is stopped "
                      "(sudo hyeongi practice start)")
    if not NAME.match(name or "") or name == "stop":
        raise Refused("NAME: letters, digits, '.', '_' and '-', at most 40, e.g. nmap-syn or sqli-dvwa")
    if not iface:
        raise Refused("which interface? -i IFACE (the lab's network, e.g. vboxnet0)")
    if not _iface_exists(iface):
        raise Refused(f"there is no interface {iface}")
    c = config.load(config.DEFAULT_PATH)
    if iface in watched(c) and not allow_watched:
        raise Refused(f"{iface} is an interface HYEONGI watches: it carries this host's ordinary traffic, "
                      "not only the practice. Record on the lab's interface (or add --allow-watched)")
    for ip in ([attacker] if attacker else []) + list(victims):
        ipaddress.ip_address(ip)
    now = running()
    if now:
        raise Refused(f"already recording {now['name']} on {now['iface']}: sudo hyeongi practice record stop")
    if not shutil.which("tcpdump"):
        raise Refused("tcpdump is not installed")
    os.makedirs(DIR, exist_ok=True)
    stem = os.path.join(DIR, time.strftime("%Y%m%d-%H%M%S") + "-" + name)
    note = {"name": name, "iface": iface, "start": time.strftime("%Y-%m-%d %H:%M:%S"), "start_epoch": time.time(),
            "attacker": attacker, "victims": list(victims), "snaplen": SNAPLEN, "pcap": stem + ".pcap",
            "practice": practice_state.get("memo") or "", "hyeongi": hyeongi.__version__}
    note["pid"] = _launch(iface, note["pcap"])
    sleep(1)
    if not _alive(note["pid"]):
        raise Refused(f"tcpdump did not start on {iface}")
    _write(RUNNING, note)
    _write(stem + ".json", {k: v for k, v in note.items() if k != "pid"})
    print(f"[+] recording {name} on {iface} -> {note['pcap']}")
    if not attacker or not victims:
        print("    no --attacker / --victim given: note them before the data is used "
              "(labelling needs to know who attacked whom)")
    print("    stop with: sudo hyeongi practice record stop")
    return 0


def stop(sleep=time.sleep, quiet=False):
    try:
        with open(RUNNING, encoding="utf-8") as f:
            note = json.load(f)
    except (OSError, ValueError):
        if not quiet:
            print("[=] nothing is being recorded")
        return 0
    pid = note.pop("pid", 0)
    if _alive(pid):
        _interrupt(pid)
        for _ in range(50):
            if not _alive(pid):
                break
            sleep(0.1)
    note["end"] = time.strftime("%Y-%m-%d %H:%M:%S")
    note["seconds"] = round(time.time() - note.get("start_epoch", time.time()))
    note["packets"] = count_packets(note["pcap"])
    note["bytes"] = os.path.getsize(note["pcap"]) if os.path.exists(note["pcap"]) else 0
    _write(note["pcap"][:-5] + ".json", note)
    os.unlink(RUNNING)
    print(f"[+] recorded {note['name']}: {note['packets']} packets in {note['seconds']} s -> {note['pcap']}")
    if not note["packets"]:
        print("[!] no packets: was the practice on this interface?")
    if note.get("attacker") and note.get("victims"):
        print("    as attack data:  python3 -m ml.make_dataset --pcap " + note["pcap"]
              + " --attacker-ip " + note["attacker"] + " --this-host " + " ".join(note["victims"])
              + " --dir in --part start --out attack-" + note["name"] + ".csv")
    return 0


def records():
    notes = []
    for p in sorted(glob.glob(os.path.join(DIR, "*.json"))):
        try:
            with open(p, encoding="utf-8") as f:
                notes.append(json.load(f))
        except (OSError, ValueError):
            continue
    if not notes:
        print(f"no recordings yet ({DIR})")
        return 0
    print(f"{'start':<20} {'name':<24} {'iface':<12} {'packets':>9} {'s':>5}  attacker -> victims")
    for n in notes:
        packets = n.get("packets")
        print(f"{n.get('start', ''):<20} {n.get('name', ''):<24} {n.get('iface', ''):<12} "
              f"{'running' if 'end' not in n else packets if packets is not None else '?':>9} "
              f"{n.get('seconds', ''):>5}  {n.get('attacker') or '?'} -> {', '.join(n.get('victims') or []) or '?'}")
    print(f"{len(notes)} recordings in {DIR}")
    return 0


def main(argv, practice_state):
    """argv: what follows `practice record` or `practice records`."""
    if argv and argv[0] == "stop":
        return stop()
    name, iface, attacker, victims, allow = None, None, None, [], False
    rest = list(argv)
    while rest:
        a = rest.pop(0)
        if a in ("-i", "--iface") and rest:
            iface = rest.pop(0)
        elif a == "--attacker" and rest:
            attacker = rest.pop(0)
        elif a == "--victim" and rest:
            victims.append(rest.pop(0))
        elif a == "--allow-watched":
            allow = True
        elif name is None and not a.startswith("-"):
            name = a
        else:
            raise Refused(f"not understood: {a}")
    return start(name, iface, attacker, victims, allow, practice_state)
