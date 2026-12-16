"""Practice mode: stop HYEONGI completely for attack practice on this host, then
bring it back and check that nothing from the practice reached the training data.

  hyeongi practice start [--target IP ...] [memo...]
  hyeongi practice end
  hyeongi practice status [--exit-code]
  hyeongi practice scrub IP         remove flow rows with that address (during the
                                    practice, or after end found some)
  hyeongi practice record NAME -i IFACE [--attacker IP] [--victim IP ...]
  hyeongi practice record stop      record the practice as attack data (hyeongi.practicerec)
  hyeongi practice records          the recordings so far

start
  1. remembers whether hyeongi-capture (raw packet capture) was running, and
     which units start at boot
  2. pauses training-data collection (the window goes to pauses.log); a pause
     that was already there (hyeongi pause) is left as it is
  3. stops hyeongid, hyeongi-ids, hyeongi-xdp (the XDP program is detached)
     and hyeongi-capture, and turns their start at boot off, so a reboot during
     the practice does not bring them back (systemctl stop alone does not survive
     one: on the test laptop two reboots during an exercise restarted detection
     and XDP for 2.5 hours); checks that they and the XDP pins are gone
  4. records the time and the newest flow log file
  While practice mode is on, hyeongid waits instead of starting if something
  starts it anyway, and `hyeongi start` refuses.
end
  1. turns start at boot back on for the units that had it, starts
     hyeongi-xdp, hyeongi-ids, hyeongid
  2. resumes collection; hyeongi-capture runs again if it ran before start or
     starts at boot (so stopping everything first, then `practice start`, does
     not leave it off). If collection was paused before the practice began, it
     stays paused: that pause is not the practice's to end (hyeongi resume)
  3. checks: services up, XDP attached again (backend xdp), the newest flow log
     from before start unchanged, no flow log written during the practice, and
     (with --target) no flow row with a target address. A file that `practice
     scrub` rewrote during the practice counts as unchanged as long as it is
     exactly what scrub left (same time and size); written after that, it is not
  4. writes the result to practice.log; the exit code is 1 if a check failed

status --exit-code (for a script that must not run during a practice)
  exit code 0: not in practice mode; 3: practice mode is on; 2: it cannot be
  told (the state file is there but cannot be read, or is not what `start`
  writes). Without the option the exit code is 0 either way, as before rc64.
  A caller should treat anything but 0 as "do not run".

Pausing alone (hyeongi pause) keeps detection running; practice mode is for
when nothing of HYEONGI should run (an attack from this host, a lab exercise).
An IDS that is not HYEONGI's (Suricata writing ids.alert_file) is left running
on purpose: what it says about a practice attack is evidence for judging the
recording. The LLM review leaves the alerts of practice windows out (windows()).
Already-blocked IPs: with the XDP backend the blocklist goes with the program;
nftables blocks stay until they expire.
"""
import glob, ipaddress, json, os, subprocess, sys, time

from hyeongi import config
from hyeongi.collect import DATA, main as collect, pause_reason

STATE = os.path.join(DATA, "practice.json")
LOG = os.path.join(DATA, "practice.log")
CORE = ("hyeongi-xdp", "hyeongi-ids", "hyeongid")
CAPTURE = "hyeongi-capture"


def _active(unit):
    if config.WINDOWS:
        return "unknown"
    r = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True)
    return r.stdout.strip() or "unknown"


def _systemctl(action, *units):
    """One systemctl call (systemd orders the units by their After=). Returns what
    systemctl complained about, "" if nothing: a failure here used to be thrown
    away, and the practice then went on with HYEONGI still running."""
    if config.WINDOWS or not units:
        return ""
    r = subprocess.run(["systemctl", action, *units], check=False, capture_output=True, text=True)
    return ((r.stderr or r.stdout or f"exit {r.returncode}").strip() if r.returncode else "")


def _enabled(unit):
    if config.WINDOWS:
        return "unknown"
    r = subprocess.run(["systemctl", "is-enabled", unit], capture_output=True, text=True)
    return r.stdout.strip() or "unknown"


def _flow_files(c):
    return sorted(glob.glob(os.path.join(c["capture"]["dir"], "flows-*.csv")), key=os.path.getmtime)


def _rows_with(path, ip):
    """Rows of a flow log whose src_ip or dst_ip is `ip` (compared as addresses)."""
    import csv
    from hyeongi.policy import norm_ip
    ip, n = norm_ip(ip), 0
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        r = csv.reader(fh)
        head = next(r, [])
        if "src_ip" not in head or "dst_ip" not in head:
            return 0
        i, j = head.index("src_ip"), head.index("dst_ip")
        for row in r:
            if len(row) > max(i, j) and ip in (norm_ip(row[i]), norm_ip(row[j])):
                n += 1
    return n


def _stat(path):
    st = os.stat(path)
    return {"mtime": st.st_mtime, "size": st.st_size}


def _scrubbed_note(rewritten):
    """In practice mode, remember the files scrub rewrote and how it left them,
    so that `end` does not take scrub's own writing for traffic during the practice."""
    s = state()
    if not s or not rewritten:
        return
    s.setdefault("scrubbed", {}).update(rewritten)
    tmp = STATE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(s, f, ensure_ascii=False, indent=1)
    os.replace(tmp, STATE)


def _as_left(path, rec):
    """True if `path` is exactly as `rec` ({mtime, size}) says it was left."""
    try:
        return bool(rec) and _stat(path) == {"mtime": rec["mtime"], "size": rec["size"]}
    except (OSError, KeyError, TypeError):
        return False


def scrub(ip):
    """Remove flow rows whose src_ip or dst_ip is `ip` from every flow log except
    the newest one while hyeongid is running (it is still being written)."""
    import csv
    from hyeongi.policy import norm_ip
    ipaddress.ip_address(ip)
    c = config.load(config.DEFAULT_PATH)
    files = _flow_files(c)
    if files and _active("hyeongid") == "active":
        files = files[:-1]
    ip, total, rewritten = norm_ip(ip), 0, {}
    for f in files:
        if not _rows_with(f, ip):
            continue
        with open(f, newline="", encoding="utf-8", errors="replace") as fh:
            rows = list(csv.reader(fh))
        i, j = rows[0].index("src_ip"), rows[0].index("dst_ip")
        keep = [rows[0]] + [r for r in rows[1:]
                            if not (len(r) > max(i, j) and ip in (norm_ip(r[i]), norm_ip(r[j])))]
        st = os.stat(f)
        with open(f + ".tmp", "w", newline="", encoding="utf-8") as fh:
            csv.writer(fh).writerows(keep)
        os.chmod(f + ".tmp", st.st_mode & 0o777)
        os.replace(f + ".tmp", f)
        rewritten[os.path.basename(f)] = _stat(f)
        total += len(rows) - len(keep)
        print(f"  {os.path.basename(f)}: {len(rows) - len(keep)} rows removed")
    _scrubbed_note(rewritten)
    _log(f"scrub {ip}: {total} rows")
    print(f"[+] removed {total} flow rows with {ip}")
    return 0


def state():
    try:
        with open(STATE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _log(line):
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S%z')} {line}\n")


def start(memo="", targets=()):
    if state():
        s = state()
        print(f"[=] already in practice mode since {s['start']} ({s.get('memo') or '-'})")
        return 0
    c = config.load(config.DEFAULT_PATH)
    for t in targets:
        ipaddress.ip_address(t)                       # refuse anything that is not an address
    cap = _active(CAPTURE)
    core, absent, capture = _units()
    complaints = []
    boot = {u: _enabled(u) for u in core + capture}
    on_boot = [u for u, e in boot.items() if e == "enabled"]
    before = pause_reason()                           # paused already: not ours to resume
    collect(["pause", "practice:", memo or "-"])
    if config.WINDOWS:
        from hyeongi.ctl import stop_all
        stop_all()
    else:
        if on_boot:                                   # a reboot must not bring them back
            complaints.append(("disable", _systemctl("disable", *on_boot)))
        complaints.append(("stop", _systemctl("stop", *core, *capture)))
    time.sleep(2)
    from hyeongi import xdp
    states = {u: _active(u) for u in core + capture}
    up = [u for u, st in states.items() if st == "active"]
    pins = os.path.exists(xdp.PIN_DIR) and bool(os.listdir(xdp.PIN_DIR))
    files = _flow_files(c)
    last = {"name": os.path.basename(files[-1]), "mtime": os.path.getmtime(files[-1]),
            "size": os.path.getsize(files[-1])} if files else None
    s = {"start": time.strftime("%Y-%m-%d %H:%M:%S"), "start_epoch": time.time(),
         "memo": memo, "targets": list(targets), "capture_was": cap, "last_flow": last,
         "enabled_before": on_boot, "paused_before": before}
    with open(STATE, "w", encoding="utf-8") as f:
        json.dump(s, f, ensure_ascii=False, indent=1)
    _log(f"start {memo or '-'} targets={','.join(targets) or '-'} capture_was={cap}")
    print(f"[+] practice mode ON since {s['start']}: collection paused, HYEONGI stopped")
    for u, st in states.items():
        print(f"    {u:<18} {st}" + ("   (start at boot off until practice end)" if u in on_boot else ""))
    for u in absent:
        print(f"    {u:<18} not installed")
    if "hyeongi-ids" in absent and c.get("ids", {}).get("alert_file"):
        print(f"    alerts are read from {c['ids']['alert_file']}: the program writing that file is not "
              "HYEONGI's and is left running on purpose")
        print("      (its alerts during the practice are kept as evidence; the LLM review leaves them out)")
    for action, why in complaints:
        if why:
            print(f"[!] systemctl {action}: {why.splitlines()[-1]}")
    print(f"    XDP pins           {'still there' if pins else 'gone'}")
    if last:
        print(f"    newest flow log    {last['name']} ({time.strftime('%H:%M:%S', time.localtime(last['mtime']))})")
    if before is not None:
        print(f"    collection was already paused ({before}): practice end leaves it paused")
    still = [u for u in on_boot if _enabled(u) == "enabled"]
    if up or pins or still:
        print("[!] not fully stopped: " + ", ".join(up + (["XDP pins"] if pins else [])
                                                     + [f"{u} still starts at boot" for u in still]))
        return 1
    print("    end with: sudo hyeongi practice end")
    return 0


def _installed(unit):
    """False for a unit systemd does not know. hyeongi-ids is Snort's: a host whose
    alerts come from Suricata has no such unit. On the test laptop (2026-12-10) the
    `systemctl stop` that named it next to the others left all of them running."""
    return config.WINDOWS or _enabled(unit) != "not-found"


def _units():
    """(core units installed here, core units not installed, capture unit or ())"""
    core = tuple(u for u in CORE if _installed(u))
    return core, tuple(u for u in CORE if u not in core), ((CAPTURE,) if _installed(CAPTURE) else ())


def end():
    s = state()
    if not s:
        print("[=] not in practice mode")
        return 0
    c = config.load(config.DEFAULT_PATH)
    from hyeongi import practicerec
    if practicerec.running():                         # a recording belongs to the practice: end it first
        print("[=] a practice recording was still going on; stopping it")
        practicerec.stop()
    t1 = time.time()
    os.unlink(STATE)                                  # lets a waiting hyeongid go on
    if config.WINDOWS:
        from hyeongi.ctl import start_all
        start_all()
    else:
        if s.get("enabled_before"):
            _systemctl("enable", *s["enabled_before"])
        core = _units()[0]
        if "hyeongi-xdp" in core:
            _systemctl("restart", "hyeongi-xdp")    # oneshot: restart = attach again
        _systemctl("start", *[u for u in ("hyeongi-ids", "hyeongid") if u in core])
    reason = pause_reason()
    kept = reason is not None and not reason.startswith("practice:")
    if not kept:                                      # the pause is the practice's own
        collect(["resume"])                           # also starts hyeongi-capture
        if s.get("capture_was") != "active" and CAPTURE not in (s.get("enabled_before") or []):
            _systemctl("stop", CAPTURE)           # was off and does not start at boot: leave it off
    time.sleep(5)

    ok, lines = True, []
    def check(good, text):
        nonlocal ok
        ok = ok and good
        lines.append(f"  [{'OK' if good else '!!'}] {text}")

    core, absent, _ = _units()
    states = {u: _active(u) for u in core}
    check(all(v == "active" for v in states.values()),
          "services: " + ", ".join([f"{u} {v}" for u, v in states.items()]
                                   + [f"{u} not installed" for u in absent]))
    if s.get("enabled_before"):
        back = {u: _enabled(u) for u in s["enabled_before"]}
        check(all(v == "enabled" for v in back.values()),
              "start at boot restored: " + ", ".join(f"{u} {v}" for u, v in back.items()))
    if c["backend"] == "xdp" and not config.WINDOWS:
        from hyeongi import xdp
        on = xdp.loaded() and xdp.attached(xdp.target(c["xdp"]["iface"])[0]) is not False
        check(on, "XDP program attached again" if on else "XDP program not attached")
    from hyeongi.collect import paused
    if kept:
        check(paused(), f"collection still paused, as before the practice ({reason})")
    else:
        check(not paused(), "training-data collection resumed" if not paused() else "collection still paused")
    t0 = s["start_epoch"]
    files = _flow_files(c)
    scrubbed = s.get("scrubbed") or {}
    last = s.get("last_flow")
    if last:
        p = os.path.join(c["capture"]["dir"], last["name"])
        same = os.path.exists(p) and os.path.getmtime(p) == last["mtime"] and os.path.getsize(p) == last["size"]
        by_scrub = not same and _as_left(p, scrubbed.get(last["name"]))
        check(same or by_scrub, f"flow log from before the practice unchanged ({last['name']})"
              + (" - rewritten only by practice scrub" if by_scrub else ""))
    during = [os.path.basename(f) for f in files if t0 < os.path.getmtime(f) < t1
              and not _as_left(f, scrubbed.get(os.path.basename(f)))]
    check(not during, "no flow log written during the practice" if not during
          else "flow logs written during the practice: " + ", ".join(during))
    for t in s.get("targets", []):
        hits = []
        for f in files:
            if os.path.getmtime(f) < t0 - 60:
                continue
            n = _rows_with(f, t)
            if n:
                hits.append(f"{os.path.basename(f)} ({n})")
        check(not hits, f"no flow rows with target {t}" if not hits
              else f"flow rows with target {t}: " + ", ".join(hits))
    mins = (t1 - t0) / 60
    _log(f"end after {mins:.0f} min, checks {'ok' if ok else 'FAILED'}")
    print(f"[+] practice mode OFF ({s['start']} - {time.strftime('%H:%M:%S')}, {mins:.0f} min): "
          "HYEONGI running again")
    print("\n".join(lines))
    if kept:
        print(f"[=] collection was paused before the practice ({reason}) and stays paused: sudo hyeongi resume")
    print("[+] training data is clean" if ok else
          "[!] a check failed; see above. Rows of a target: sudo hyeongi practice scrub <IP>")
    return 0 if ok else 1


def _log_time(tok):
    """Local naive datetime of a practice.log time ("2026-12-13T20:41:07+0900"), or None."""
    import datetime
    try:
        return datetime.datetime.strptime(tok, "%Y-%m-%dT%H:%M:%S%z").astimezone().replace(tzinfo=None)
    except ValueError:
        try:                                          # written where %z gave nothing
            return datetime.datetime.strptime(tok[:19], "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            return None


def windows(now=None):
    """[(start, end)] of every practice this host knows of, as local naive
    datetimes, oldest first: the finished ones from practice.log (a `start` line
    and the next `end` line) and the one going on now (state file; its end is
    `now`). A `start` line with no `end` after it that is not the practice going
    on now has no known end and is left out: guessing one would hide alerts that
    have nothing to do with a practice."""
    import datetime
    now = now or datetime.datetime.now()
    out, open_at = [], None
    try:
        with open(LOG, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        lines = []
    for line in lines:
        parts = line.split()
        if len(parts) < 2 or parts[1] not in ("start", "end"):
            continue
        t = _log_time(parts[0])
        if t is None:
            continue
        if parts[1] == "start":
            open_at = t
        elif open_at is not None:
            out.append((open_at, t))
            open_at = None
    s = state()
    if s and s.get("start_epoch"):
        try:
            out.append((datetime.datetime.fromtimestamp(float(s["start_epoch"])), now))
        except (TypeError, ValueError, OverflowError, OSError):
            pass
    return sorted(out)


IN_PRACTICE, CANNOT_TELL = 3, 2      # `status --exit-code`; 0 = not in practice mode


def mode():
    """"off", "on" or "unknown". state() answers None both when there is no state
    file and when the file cannot be read; for a caller that must stay away
    during a practice the second is not "off"."""
    try:
        with open(STATE, encoding="utf-8") as f:
            s = json.load(f)
    except FileNotFoundError:
        return "off"
    except (OSError, ValueError):
        return "unknown"
    return "on" if isinstance(s, dict) and s else "unknown"


def status(exit_code=False):
    m = mode()
    s = state() if m == "on" else None
    if m == "unknown":
        print(f"cannot tell: {STATE} is there but cannot be read as a practice state")
    elif not s:
        print("not in practice mode")
    else:
        print(f"practice mode since {s.get('start', '?')} ({s.get('memo') or '-'})"
              + (f", targets {', '.join(s['targets'])}" if s.get("targets") else ""))
    if not exit_code:
        return 0
    return {"off": 0, "on": IN_PRACTICE}.get(m, CANNOT_TELL)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    cmd = argv[0] if argv else "status"
    rest = argv[1:]
    if cmd == "start":
        targets, memo = [], []
        while rest:
            a = rest.pop(0)
            if a == "--target" and rest:
                targets.append(rest.pop(0))
            else:
                memo.append(a)
        try:
            return start(" ".join(memo), targets)
        except ValueError as e:
            print(f"[x] not an IP address: {e}", file=sys.stderr)
            return 2
    if cmd == "end":
        return end()
    if cmd == "status":
        if [a for a in rest if a != "--exit-code"]:
            print(f"[x] not understood: {' '.join(rest)}", file=sys.stderr)
            return 2
        return status(exit_code="--exit-code" in rest)
    if cmd in ("record", "records"):
        from hyeongi import practicerec
        if not config.WINDOWS and os.geteuid() != 0 and not (cmd == "records"):
            print("[x] recording needs root: sudo hyeongi practice record ...", file=sys.stderr)
            return 2
        try:
            return practicerec.records() if cmd == "records" else practicerec.main(rest, state())
        except practicerec.Refused as e:
            print(f"[x] {e}", file=sys.stderr)
            return 2
        except ValueError as e:
            print(f"[x] not an IP address: {e}", file=sys.stderr)
            return 2
    if cmd == "scrub" and len(rest) == 1:
        try:
            return scrub(rest[0])
        except ValueError as e:
            print(f"[x] not an IP address: {e}", file=sys.stderr)
            return 2
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
