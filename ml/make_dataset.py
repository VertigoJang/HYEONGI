#!/usr/bin/env python3
"""Turn PCAP(s) or agent flow CSVs into a labelled nfstream flow dataset.

A flow is labelled attack (1) if its source OR destination IP is in the given
attacker set (exact IPs and/or CIDRs); otherwise benign (0). This works for
self-generated lab captures (you know the attacker IP) and for CIC-IDS2017
PCAPs (use the documented attacker IPs; note external attacks are NAT'd and
appear as 172.16.0.1 in victim-side captures).

  python3 -m ml.make_dataset --pcap attack.pcap --pcap benign.pcap \
      --attacker-ip 203.0.113.66 --out flows.csv
  python  -m ml.make_dataset --flows "C:/ProgramData/HYEONGI/flows/*.csv" --label 0 --out benign.csv

Networks: flow logs since 3.0.0rc34 carry a `net` column (the name given with
`hyeongi name-here`, else gw-xxxxxxxx, else unknown); older rows and PCAPs
get "unknown" unless --set-net names them. The output keeps the column, so
you can train on some networks and evaluate on others:

  python3 -m ml.make_dataset --flows "/var/lib/hyeongi/flows/*.csv" --label 0 --net home --out home.csv
  python3 -m ml.make_dataset --flows "/var/lib/hyeongi/flows/*.csv" --label 0 --exclude-net home --out other.csv
  python3 -m ml.make_dataset --pcap lab.pcap --attacker-ip 10.199.0.2 --set-net lab --out lab.csv

Direction: flow logs since 3.0.0rc37 carry `dir` ("in" = another host started
the flow, "out" = this host did). For older logs and PCAPs it is inferred per
file: this host's addresses are the ones present in most flows, and the ones
that talk TCP with several others (own_addresses). In a capture of two hosts
that cannot be told (the attacker is in as many flows as the victim): name
this host with --this-host there. The live detectors only act on inbound
flows, so build benign training/evaluation data from those:

  python3 -m ml.make_dataset --flows "/var/lib/hyeongi/flows/*.csv" --label 0 --dir in --out benign-in.csv

Part: flow logs since 3.0.0rc46 carry `part`: "start" (the connection starts in
this record), "cont" (a later piece of a connection seen before) or "mid" (a
piece of a connection nobody saw start). The live detector only judges "start"
records, and before rc46 `dir` came from the source of each record, so in
older logs the later pieces of this host's own connections are marked "in".
For rows without `part` (older logs, PCAPs) both are worked out again here, in
time order over all the inputs, the way the live detector does it since rc46
(hyeongi.flowpart): `part` from the SYN and the records seen before, `dir` from
whoever started the connection. The logs themselves are not changed, and
--no-replay keeps what they say.

  python3 -m ml.make_dataset --flows "/var/lib/hyeongi/flows/*.csv" --label 0 --dir in --part start --out benign-in.csv

Source: every row keeps the name of the input file it came from (`source`) and
the time of its first packet in ms (`first_ms`), so a dataset can later be split
by capture or by time instead of by random rows (ml.eval --by-source).

Cut: nfstream ends a flow record after `idle` seconds without a packet and
every `active` seconds. The live detector and the flow logs use ml.idle and
ml.active (15 and 120); PCAPs are read with the same two, so that a recording
and a flow log describe the same kind of record. --idle / --active change them.

Size: a recording of a port scan is one flow per probe, over a hundred thousand
one-packet flows from a single scan of all ports. --max-per-source N keeps at
most N rows of each input, picked at random with a fixed seed after the other
filters, so that one recording does not outweigh the rest of the training data.
It applies to every input of the call: make the benign dataset in another call.

  python3 -m ml.make_dataset --pcap nmap-syn.pcap --attacker-ip 172.28.128.45 \
      --this-host 172.28.128.39 --dir in --part start --max-per-source 500 --out attack-nmap-syn.csv

Time: some stretches of time are not what the data is meant to show: the host's
network was faulty, somebody probed it by hand, another job filled the link.
--exclude-windows FILE leaves out every row whose packets fall in one of the
windows listed in FILE. One window per line: the first two times on the line are
its start and its end, the rest of the line says why. A time is YYYY-MM-DD HH:MM
with optional seconds, a T in place of the space, and an optional UTC offset
(+09:00, +0900, Z); without an offset it is this computer's local time. Empty
lines and what follows a # are skipped. A row is left out when it overlaps a
window at all (first packet to last packet). The count per window is printed, so
a window that matches nothing is seen.

  2026-12-13 20:30  2026-12-13 21:24  mini PC: packets marked EF were not delivered
  2026-12-16T00:30:00+09:00 2026-12-16T01:06:00+09:00 the same again
"""
import argparse, ipaddress, os, re
from datetime import datetime
import numpy as np
import pandas as pd
from hyeongi.config import DEFAULTS
from hyeongi.features import FEATURES
from hyeongi.flowpart import Origins

REPLAY_NEEDS = ("protocol", "src_port", "dst_port", "src2dst_syn_packets", "src2dst_ack_packets",
                "src2dst_packets", "dst2src_syn_packets", "dst2src_packets", "dst2src_rst_packets",
                "src2dst_rst_packets", "bidirectional_duration_ms")

CAP_SEED = 42     # --max-per-source: the same rows every time, so a dataset can be made again


WHEN = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?")


def when_ms(text):
    """A time as ms since the epoch. Without a UTC offset it is local time."""
    s = text.strip().replace(" ", "T", 1)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)       # +0900 -> +09:00, for Python before 3.11
    return datetime.fromisoformat(s).timestamp() * 1000


def read_windows(path):
    """[(start ms, end ms, the line)] from a file of time windows (see Time above).
    ValueError names the file and the line that cannot be read."""
    out = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            text = line.split("#", 1)[0].strip()
            if not text:
                continue
            times = WHEN.findall(text)
            if len(times) < 2:
                raise ValueError(f"{path}:{n}: a window needs a start and an end time, e.g. "
                                 "2026-12-13 20:30  2026-12-13 21:24  why")
            try:
                start, end = when_ms(times[0]), when_ms(times[1])
            except ValueError as e:
                raise ValueError(f"{path}:{n}: {e}") from None
            if end < start:
                raise ValueError(f"{path}:{n}: the window ends before it starts")
            out.append((start, end, " ".join(text.split())))
    return out


def in_windows(first_ms, duration_ms, windows, counts=None):
    """True for the rows that overlap one of the windows: first_ms / duration_ms
    are the time of the first packet and the length of each row. A row without a
    time overlaps none. counts[i] grows by the rows of window i."""
    first = pd.to_numeric(first_ms, errors="coerce").to_numpy(dtype=float)
    last = first + pd.to_numeric(duration_ms, errors="coerce").fillna(0).to_numpy(dtype=float)
    hit = np.zeros(len(first), bool)
    for i, (start, end, _) in enumerate(windows):
        m = (first <= end) & (last >= start)
        if counts is not None:
            counts[i] += int(m.sum())
        hit |= m
    return hit


def matcher(ips, nets):
    ipset = set(ips); nets = [ipaddress.ip_network(n) for n in nets]
    def m(s):
        try: ip = ipaddress.ip_address(s)
        except ValueError: return False
        return s in ipset or any(ip in n for n in nets)
    return m

def nobodys(ip, senders):
    """True for an address no host has as its own: multicast, unspecified,
    broadcast. A directed broadcast address cannot be told from its form alone
    (the netmask is not in the data): it ends in .255 and never sends."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if a.is_multicast or a.is_unspecified or ip == "255.255.255.255":
        return True
    return ip.endswith(".255") and ip not in senders


def own_addresses(df, min_share=0.5, min_rows=0.05, peers=3):
    """This host's addresses in a host capture. A host sees its own unicast
    traffic, and the multicast and broadcast of its neighbours; so only flows
    between two real addresses count (nobodys), in two steps.

    1. The address present in most of those flows, then the most present in the
       flows left, and so on while one covers at least `min_share` of what is
       left (a laptop has one IPv4 address per network it was on, plus its IPv6
       addresses).
    2. Addresses used too briefly for step 1: an address that talks TCP with
       `peers` or more others, in flows that involve none of the addresses
       found so far, is this host's too."""
    rest = df[["src_ip", "dst_ip"]].astype(str)
    senders = set(rest.src_ip)
    shared = {ip for ip in senders | set(rest.dst_ip) if nobodys(ip, senders)}
    rest = rest[~rest.src_ip.isin(shared) & ~rest.dst_ip.isin(shared)]
    own, n = set(), len(rest)
    while len(rest) >= max(1, min_rows * n):
        counts = pd.concat([rest.src_ip, rest.dst_ip]).value_counts()
        if counts.empty or counts.iloc[0] < min_share * len(rest):
            break
        ip = counts.index[0]
        own.add(ip)
        rest = rest[(rest.src_ip != ip) & (rest.dst_ip != ip)]
    if "protocol" not in df.columns:
        return own
    tcp = pd.to_numeric(df["protocol"], errors="coerce") == 6
    t = df.loc[tcp, ["src_ip", "dst_ip"]].astype(str)
    t = t[~t.src_ip.isin(own) & ~t.dst_ip.isin(own) & (t.src_ip != t.dst_ip)]
    while len(t):
        ends = pd.concat([t.rename(columns={"src_ip": "a", "dst_ip": "b"}),
                          t.rename(columns={"dst_ip": "a", "src_ip": "b"})]).drop_duplicates()
        others = ends.groupby("a")["b"].nunique()
        if others.max() < peers:
            break
        ip = others.idxmax()
        own.add(ip)
        t = t[(t.src_ip != ip) & (t.dst_ip != ip)]
    return own


def infer_dir(df, own=None):
    """`dir` of every row from this host's addresses: the ones given (own), or
    the ones found by own_addresses."""
    own = set(own) if own else own_addresses(df)
    src, dst = df["src_ip"].astype(str), df["dst_ip"].astype(str)
    return pd.Series(np.where(src.isin(own), "out", np.where(dst.isin(own), "in", "")),
                     index=df.index), own


def replay(origins, df, d, part):
    """`part`, and `dir` from who started the connection, for the rows of one
    input that have no `part` yet. d / part: what the input says (or what was
    inferred). origins: one flowpart.Origins for all inputs, so a connection is
    followed from one file into the next. Returns (part, dir, rows worked out,
    rows whose dir changed); nothing is worked out when a column is missing."""
    when = "ts_ms" if "ts_ms" in df.columns else "bidirectional_first_seen_ms"
    if when not in df.columns or not set(REPLAY_NEEDS) <= set(df.columns):
        return part, d, 0, 0
    src, dst = df["src_ip"].astype(str).to_numpy(), df["dst_ip"].astype(str).to_numpy()
    was = d.to_numpy(dtype=object)
    own = np.where(was == "out", src, np.where(was == "in", dst, ""))    # this host's end of the row
    first = pd.to_numeric(df[when], errors="coerce").fillna(0).to_numpy()
    last = first + pd.to_numeric(df["bidirectional_duration_ms"], errors="coerce").fillna(0).to_numpy()
    proto, sport, dport, syn, ack, packets, bsyn, bpackets, brst, rst = (df[c].to_numpy() for c in REPLAY_NEEDS[:10])
    todo = (part == "").to_numpy()
    new_part, new_dir = part.to_numpy(dtype=object).copy(), was.copy()
    for i in np.argsort(first, kind="stable"):
        p, starter = origins.classify(proto[i], src[i], sport[i], dst[i], dport[i], first[i], last[i],
                                      syn[i], ack[i], packets[i], bsyn[i], bpackets[i], brst[i], rst[i])
        if todo[i]:
            new_part[i] = p
            new_dir[i] = "" if starter is None or own[i] == "" else ("out" if starter == own[i] else "in")
    changed = int(((new_dir != was) & todo).sum())
    return pd.Series(new_part, index=df.index), pd.Series(new_dir, index=df.index), int(todo.sum()), changed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", action="append", default=[], help="PCAP file (repeatable)")
    ap.add_argument("--flows", action="append", default=[],
                    help="flow CSV written by the agent's flow logging (repeatable; globs ok)")
    ap.add_argument("--attacker-ip", nargs="*", default=[])
    ap.add_argument("--attacker-net", nargs="*", default=[])
    ap.add_argument("--label", type=int, choices=[0, 1], default=None,
                    help="force this label on all flows (else label by attacker IP)")
    ap.add_argument("--net", action="append", default=[],
                    help="keep only flows from this network tag (repeatable)")
    ap.add_argument("--exclude-net", action="append", default=[],
                    help="drop flows from this network tag (repeatable)")
    ap.add_argument("--set-net", default=None,
                    help="tag for rows that have none (PCAPs, flow logs before rc34)")
    ap.add_argument("--rename-net", action="append", default=[], metavar="OLD=NEW",
                    help="read network tag OLD as NEW (e.g. gw-9824f64c=school, rows logged "
                         "before the network was named); the logs are not changed")
    ap.add_argument("--dir", choices=["in", "out"], default=None,
                    help="keep only flows started by another host (in) or by this host (out)")
    ap.add_argument("--part", action="append", choices=["start", "cont", "mid"], default=[],
                    help="keep only these parts of a connection (repeatable; flow logs since rc46)")
    ap.add_argument("--this-host", nargs="+", default=[], metavar="IP",
                    help="this host's addresses, for inputs without a `dir` column (PCAPs, older logs). "
                         "Without it they are inferred, which can pick the wrong end in a capture of "
                         "two hosts (an attacker and a victim that never answers)")
    ap.add_argument("--no-replay", action="store_true",
                    help="keep `dir` as the inputs say and leave `part` empty for rows that have none "
                         "(default: work both out again, see Part above)")
    ap.add_argument("--idle", type=int, default=DEFAULTS["ml"]["idle"], metavar="S",
                    help="PCAPs: end a flow record after S seconds without a packet (default: ml.idle of "
                         "the configuration defaults, what the live detector uses)")
    ap.add_argument("--active", type=int, default=DEFAULTS["ml"]["active"], metavar="S",
                    help="PCAPs: cut a flow record every S seconds (default: ml.active of the "
                         "configuration defaults). Give both as the host's hyeongi.yaml has them, "
                         "if it changes them")
    ap.add_argument("--max-per-source", type=int, default=None, metavar="N",
                    help="keep at most N rows of each input (each PCAP or flow file), picked at random "
                         "with a fixed seed after the other filters. One recording of a port scan is "
                         "over a hundred thousand one-packet flows; without a limit it outweighs "
                         "everything else in the training data")
    ap.add_argument("--exclude-windows", action="append", default=[], metavar="FILE",
                    help="leave out the rows that overlap a time window listed in FILE (repeatable). One "
                         "window per line: start, end, then why; a time is YYYY-MM-DD HH:MM[:SS], local "
                         "time unless it has a UTC offset. For stretches in which the network was faulty "
                         "or the traffic was not the ordinary kind")
    ap.add_argument("--out", default="flows.csv")
    a = ap.parse_args()
    windows = []
    for path in a.exclude_windows:
        try:
            windows += read_windows(path)
        except (OSError, ValueError) as e:
            ap.error(f"--exclude-windows: {e}")
    in_window = [0] * len(windows)
    if a.max_per_source is not None and a.max_per_source < 1:
        ap.error("--max-per-source wants a number of rows, 1 or more")
    if a.idle < 1 or a.active < 1:
        ap.error("--idle and --active want seconds, 1 or more")
    renames = {}
    for r in a.rename_net:
        old, sep, new = r.partition("=")
        if not sep or not old or not new:
            ap.error(f"--rename-net wants OLD=NEW, got {r!r}")
        renames[old] = new
    import glob
    flow_files = [f for pat in a.flows for f in sorted(glob.glob(pat))]
    if not a.pcap and not flow_files:
        ap.error("give at least one --pcap or --flows file")
    att = matcher(a.attacker_ip, a.attacker_net)
    origins = Origins()
    parts = []
    sources = [("pcap", p) for p in a.pcap] + [("flows", f) for f in flow_files]
    for kind, pc in sources:
        if kind == "pcap":
            from nfstream import NFStreamer   # only needed for PCAP input
            df = NFStreamer(source=pc, statistical_analysis=True,
                            idle_timeout=a.idle, active_timeout=a.active).to_pandas()
        else:
            df = pd.read_csv(pc)
        if a.label is not None:
            lbl = pd.Series(a.label, index=df.index)
        else:
            lbl = (df["src_ip"].apply(att) | df["dst_ip"].apply(att)).astype(int)
        net = df["net"].fillna("").astype(str) if "net" in df.columns else pd.Series("", index=df.index)
        net = net.where(net != "", a.set_net or "unknown").replace(renames)
        d = df["dir"].fillna("").astype(str) if "dir" in df.columns else pd.Series("", index=df.index)
        part = df["part"].fillna("").astype(str) if "part" in df.columns else pd.Series("", index=df.index)
        inferred = ""
        if (d == "").all():
            d, own = infer_dir(df, a.this_host)
            how = "from --this-host" if a.this_host else "inferred"
            inferred = f", direction {how} (this host: {', '.join(sorted(own)) or 'not found'})"
        if not a.no_replay:
            part, d, done, turned = replay(origins, df, d, part)
            if done:
                inferred += f", part worked out for {done} rows ({turned} changed direction)"
        extra = [c for c in ("dst_port", "protocol") if c in df.columns]   # for ml.fp_report
        when = next((c for c in ("ts_ms", "bidirectional_first_seen_ms") if c in df.columns), None)
        first_ms = pd.to_numeric(df[when], errors="coerce") if when else pd.Series(np.nan, index=df.index)
        df = df[FEATURES + ["src_ip", "dst_ip"] + extra].copy(); df["label"] = lbl; df["net"] = net
        df["dir"] = d
        df["part"] = part
        df["source"] = os.path.basename(pc)      # which input a row came from, and when:
        df["first_ms"] = first_ms                # to split by capture or by time later
        n0 = len(df)
        if a.net:
            df = df[df["net"].isin(a.net)]
        if a.exclude_net:
            df = df[~df["net"].isin(a.exclude_net)]
        if a.dir:
            df = df[df["dir"] == a.dir]
        if a.part:
            df = df[df["part"].isin(a.part)]
        kept = "" if len(df) == n0 else f" (kept {len(df)} of {n0} by network/direction/part)"
        if windows:
            if when is None:
                kept += " (no time column: --exclude-windows cannot be applied to this input)"
            else:
                hit = in_windows(df["first_ms"], df["bidirectional_duration_ms"], windows, in_window)
                if hit.any():
                    kept += f" ({int(hit.sum())} rows in excluded time windows left out)"
                    df = df[~hit]
        if kind == "pcap":
            kept += f" (records cut as the live detector does: idle {a.idle} s, active {a.active} s)"
        if a.max_per_source is not None and len(df) > a.max_per_source:
            kept += f" (a random {a.max_per_source} of {len(df)} by --max-per-source)"
            df = df.sample(n=a.max_per_source, random_state=CAP_SEED).sort_index()
        parts.append(df)
        print(f"[+] {pc}: {len(df)} flows, attack={int(df['label'].sum())}{kept}{inferred}")
    out = pd.concat(parts, ignore_index=True)
    out.to_csv(a.out, index=False)
    print(f"[+] wrote {a.out}: {len(out)} flows, attack={int(out['label'].sum())}, benign={int((out['label']==0).sum())}")
    if len(out):
        print("    by network: " + ", ".join(
            f"{k}={v}" for k, v in out["net"].value_counts().items()))
        print("    by direction: " + ", ".join(
            f"{k or 'unknown'}={v}" for k, v in out["dir"].value_counts().items()))
        print("    by part: " + ", ".join(
            f"{k or 'not recorded'}={v}" for k, v in out["part"].value_counts().items()))
    if windows:
        print("    excluded time windows (rows left out, after the other filters):")
        for (_, _, text), n in zip(windows, in_window):
            print(f"      {n:>6}  {text}" + ("" if n else "   <- no row in this window"))

if __name__ == "__main__":
    main()
