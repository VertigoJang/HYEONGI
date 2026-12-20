"""How good is a day of collected normal traffic? (`hyeongi quality`)

The flow log is the benign half of the training data, and the half that is hard
to get is what comes IN to this host: the attacks are inbound, so the model
needs inbound connections that are normal to tell them from. This counts, for
each day, what the log holds, so that "is the collection getting better?" has a
number for an answer.

  python3 -m hyeongi.quality                 the last 7 days, as a table
  python3 -m hyeongi.quality --days 14
  python3 -m hyeongi.quality --write --yesterday     what a nightly timer runs:
        writes <data>/quality/YYYY-MM-DD.json and prints one line

Reads the flow log only (root, as the log is). Prints counts and port numbers,
never an address.
"""
import argparse, csv, datetime, glob, json, os, re, sys, time

from hyeongi import config
from hyeongi.collect import DATA

OUT = os.path.join(DATA, "quality")
ATTACK = os.path.join(DATA, "attack")
PROTO = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmp6"}
NAME = re.compile(r"flows-(\d{8})-(\d{6})\.csv$")
# A day is called thin on a point below these. First guesses, to be set from what
# a few weeks of reports show (config quality.thin).
THIN = {"inbound_starts": 300, "hours": 8, "sources": 2, "kinds": 4}


def day_bounds(day):
    start = datetime.datetime.combine(day, datetime.time())
    return start.timestamp(), (start + datetime.timedelta(days=1)).timestamp()


def files_for(flow_dir, day):
    """Flow files that can hold rows of `day`: begun before the day ends (the time
    in the name) and written to after it began (the file's time)."""
    lo, hi = day_bounds(day)
    out = []
    for f in sorted(glob.glob(os.path.join(flow_dir, "flows-*.csv"))):
        m = NAME.search(f)
        try:
            began = time.mktime(time.strptime(m.group(1) + m.group(2), "%Y%m%d%H%M%S")) if m else 0
            if began < hi and os.path.getmtime(f) >= lo:
                out.append(f)
        except (OSError, ValueError, OverflowError):
            continue
    return out


def recordings(path=ATTACK):
    """[(start, end)] in epoch seconds of the attack recordings made on this host."""
    out = []
    for f in glob.glob(os.path.join(path, "*.json")):
        try:
            with open(f, encoding="utf-8") as fh:
                n = json.load(fh)
            out.append((float(n["start_epoch"]), float(n["start_epoch"]) + float(n.get("seconds") or 0)))
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return sorted(out)


def practice_windows():
    from hyeongi import practice
    return [(a.timestamp(), b.timestamp()) for a, b in practice.windows()]


def inside(t, spans):
    return any(a <= t <= b for a, b in spans)


def longest_gap(minutes, upto):
    """Longest run of minutes of the day with no row at all, among the first `upto`."""
    best = run = 0
    for m in range(upto):
        run = 0 if m in minutes else run + 1
        best = max(best, run)
    return best


def report(day, flow_dir, generator_ports=(), practice=(), attacks=(), now=None, thin=None):
    """Counts for one local day. `generator_ports`: "tcp/8080"-style names of the
    ports a traffic generator talks to, to tell made traffic from the rest."""
    lo, hi = day_bounds(day)
    now = time.time() if now is None else now
    gen = set(generator_ports)
    r = {"day": day.isoformat(), "rows": 0, "dir": {"in": 0, "out": 0, "none": 0},
         "inbound_starts": 0, "generator": 0, "ssh": 0, "other": 0, "outbound_starts": 0,
         "in_practice": 0, "in_recording": 0, "unreadable": 0}
    kinds, sources, hours, minutes, nets = {}, set(), set(), set(), set()
    for f in files_for(flow_dir, day):
        try:
            fh = open(f, newline="", encoding="utf-8", errors="replace")
        except OSError:
            continue
        with fh:
            for row in csv.DictReader(fh):
                try:
                    t = int(row["ts_ms"]) / 1000
                except (KeyError, TypeError, ValueError):
                    r["unreadable"] += 1
                    continue
                if t < lo or t >= hi:
                    continue
                r["rows"] += 1
                minutes.add(int((t - lo) // 60))
                d = row.get("dir") or "none"
                r["dir"][d if d in r["dir"] else "none"] += 1
                if row.get("net"):
                    nets.add(row["net"])
                if practice and inside(t, practice):
                    r["in_practice"] += 1
                if attacks and inside(t, attacks):
                    r["in_recording"] += 1
                if row.get("part") != "start":
                    continue
                if d == "out":
                    r["outbound_starts"] += 1
                elif d == "in":
                    kind = PROTO.get(row.get("protocol", ""), row.get("protocol", "?")) + "/" + (row.get("dst_port") or "?")
                    r["inbound_starts"] += 1
                    kinds[kind] = kinds.get(kind, 0) + 1
                    sources.add(row.get("src_ip"))
                    hours.add(int((t - lo) // 3600))
                    r["generator" if kind in gen else "ssh" if kind == "tcp/22" else "other"] += 1
    upto = int(min(hi, max(lo, now)) - lo) // 60
    r.update(sources=len(sources), kinds=len(kinds), hours=len(hours),
             top=sorted(kinds.items(), key=lambda kv: (-kv[1], kv[0]))[:8],
             minutes_with_rows=len(minutes), minutes_of_day=upto, longest_gap_min=longest_gap(minutes, upto),
             nets=sorted(nets), partial=now < hi)
    t = dict(THIN, **(thin or {}))
    r["thin"] = [k for k in ("inbound_starts", "hours", "sources", "kinds") if r[k] < t[k]]
    return r


def line(r):
    return (f"{r['day']}{'*' if r.get('partial') else ' '} rows {r['rows']:>6}  in-starts {r['inbound_starts']:>5} "
            f"(gen {r['generator']}, ssh {r['ssh']}, other {r['other']})  sources {r['sources']}  kinds {r['kinds']}  "
            f"hours {r['hours']:>2}/24  gap {r['longest_gap_min']:>4} min  practice {r['in_practice']}  "
            f"recording {r['in_recording']}" + ("  thin: " + ",".join(r["thin"]) if r["thin"] else ""))


LEGEND = """  in-starts  connections that came IN to this host and began in the record (what training uses)
  gen/ssh/other  to the traffic generator's ports / to SSH (made and real cannot be told apart) / the rest
  sources, kinds  how many hosts they came from, how many protocol/port pairs they went to
  hours      hours of the day with at least one of them
  gap        longest stretch with no row at all (collection or the network was down)
  practice, recording  rows inside a practice window or an attack recording: 0 is clean
  thin       points below the marks in THIN;  * = the day is not over"""


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--config", default=None)
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--yesterday", action="store_true", help="only yesterday")
    ap.add_argument("--day", default=None, help="only this day (YYYY-MM-DD)")
    ap.add_argument("--write", action="store_true", help="save each finished day as <data>/quality/DAY.json")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    c = config.load(a.config)
    q = c.get("quality") or {}
    if not os.access(c["capture"]["dir"], os.R_OK | os.X_OK):
        sys.exit(f"cannot read the flow log in {c['capture']['dir']} (run as root: sudo hyeongi quality)")
    today = datetime.date.today()
    if a.day:
        days = [datetime.date.fromisoformat(a.day)]
    elif a.yesterday:
        days = [today - datetime.timedelta(days=1)]
    else:
        days = [today - datetime.timedelta(days=i) for i in range(max(1, a.days) - 1, -1, -1)]
    prac, att = practice_windows(), recordings()
    out = []
    for d in days:
        saved = os.path.join(OUT, d.isoformat() + ".json")
        r = None
        if d < today and not a.write:
            try:
                with open(saved, encoding="utf-8") as f:
                    r = json.load(f)
            except (OSError, ValueError):
                r = None
        if r is None:
            r = report(d, c["capture"]["dir"], q.get("generator_ports") or (), prac, att, thin=q.get("thin"))
            if a.write and not r["partial"]:
                os.makedirs(OUT, exist_ok=True)
                with open(saved + ".tmp", "w", encoding="utf-8") as f:
                    json.dump(r, f, ensure_ascii=False, indent=1)
                os.replace(saved + ".tmp", saved)
        out.append(r)
    if a.json:
        print(json.dumps(out, ensure_ascii=False, indent=1))
    else:
        for r in out:
            print(line(r))
            if len(out) == 1:
                print("  top:", ", ".join(f"{k} {n}" for k, n in r["top"]) or "none")
        if not (a.yesterday or a.day):
            print(LEGEND)
    return 0


if __name__ == "__main__":
    sys.exit(main())
