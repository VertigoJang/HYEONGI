#!/usr/bin/env python3
"""ML flow detector: classify live flows and feed the shared blocklist.

Uses nfstream for live flow features (same 57 features as training), a trained
RandomForest, and hyeongi.blocklist for enforcement. Same safety rules as the
IDS bridge (loopback / RFC1918 never blocked; default --dry-run).

  sudo python3 -m hyeongi.ml_detector -i eth0 --model model.joblib --dry-run
  sudo python3 -m hyeongi.ml_detector -i eth0 --model model.joblib --backend nft --threshold 0.9
"""
import argparse

from hyeongi.blocklist import Blocklist
from hyeongi.features import FEATURES
from hyeongi.policy import norm_ip, should_skip, to_everyone  # noqa: F401  (kept importable from here)


def attack_proba(clf, flow):
    """Attack-class probability for a single nfstream flow object."""
    x = [[getattr(flow, f, 0) or 0 for f in FEATURES]]
    classes = list(clf.classes_)
    if 1 in classes:
        return float(clf.predict_proba(x)[0][classes.index(1)])
    return float(clf.predict(x)[0])


ML_GID = 9000   # gid used for ML detections in the shared alert format


class AlertWriter:
    """Append ML detections as Snort-style JSON lines, so the LLM triage and
    the alert parser treat them like any other alert (gid 9000)."""

    def __init__(self, path, max_bytes=50 * 1024 * 1024):
        import os
        self.path, self.max = path, max_bytes
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    def write(self, src, dst, port, proto, p):
        import json, os, time
        try:
            if os.path.exists(self.path) and os.path.getsize(self.path) > self.max:
                os.replace(self.path, self.path + ".1")
            msg = f"HYEONGI-ML attack-like flow p={p:.2f} -> {dst}:{port}"
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps({"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
                                    "gid": ML_GID, "sid": 1, "rev": 1, "msg": msg,
                                    "src_addr": src, "dst_addr": dst, "dst_port": port,
                                    "proto": proto, "score": round(p, 4)}) + "\n")
        except OSError:
            pass


def run(iface, clf=None, bl=None, threshold=0.9, block_private=False,
        idle=15, active=120, log=print, on_flow=None, stop=None,
        skip=(), local=None, refresh=3600, on_event=None, alerts=None, clock=None, policy=None,
        retry=60, origins=None, own=None):
    """Classify live flows on `iface`.

    Only records in which a connection starts are classified (see
    hyeongi.flowpart): a later piece of a connection names as its source
    whoever spoke first after the cut, which need not be the one who started it.
    A connection this host started is not classified either (`own`): its source
    is this host, which is never acted on. Nor is a flow to a multicast or
    broadcast address (policy.to_everyone): a neighbour announcing itself to
    everyone is not a connection to this host, and the training data (flows
    another host started to this one, `dir` in) has no such row. All of them are
    still handed to on_flow, so the flow logs do not change.

    clf: trained classifier, or None to only observe flows (e.g. for logging).
    bl:  Blocklist to enforce with, or None for dry-run.
    on_flow: optional callback(flow, part, starter) for every finished flow
      (flow logging); part is "start" / "cont" / "mid", starter the address
      that started the connection or None.
    origins: optional flowpart.Origins that remembers who started what.
    own: this host's own addresses (anything `in` works on, e.g.
      netinfo.Direction().own), or None to classify its connections too.
    stop: optional threading.Event; checked between flows.
    skip / local: never-block IPs (config skip:, and this host's DNS servers,
      gateway and own addresses); same rules as the IDS bridge.
    refresh: seconds before a source that keeps scoring high is acted on again
      (= block_timeout, so it is blocked again once the block expired).
    retry: seconds after which a block that FAILED is tried again.
    on_event: optional callback(alert_dict, action) for the status board.
    alerts: optional AlertWriter; every high-scoring flow is recorded there.
    """
    import time
    from nfstream import NFStreamer
    from hyeongi.flowpart import START, Origins
    clock = clock or time.monotonic
    if origins is None:
        origins = Origins()
    seen = {}; skip = {norm_ip(str(x)) for x in skip}
    ev = on_event or (lambda a, act: None)
    what = f"classifying (threshold {threshold})" if clf is not None else "observing"
    log(f"[*] {what} live flows on {iface}")
    for flow in NFStreamer(source=iface, statistical_analysis=True,
                           idle_timeout=idle, active_timeout=active):
        if stop is not None and stop.is_set():
            break
        part, starter = origins.of(flow)
        if on_flow is not None:
            on_flow(flow, part, starter)
        if clf is None or part != START:
            continue
        src = norm_ip(flow.src_ip)
        if own is not None and src in own:
            continue
        if to_everyone(flow.dst_ip, own):
            continue
        p = attack_proba(clf, flow)
        if p < threshold:
            continue
        al = {"src": src, "gid": ML_GID, "sid": 1, "ids": "ml",
              "msg": f"HYEONGI-ML attack-like flow p={p:.2f} -> {flow.dst_ip}:{flow.dst_port}"}
        if alerts is not None:
            alerts.write(src, flow.dst_ip, flow.dst_port, flow.protocol, p)
        now = clock()
        if src in seen and now - seen[src] < refresh:
            ev(al, "recent"); continue
        if src in skip or should_skip(src, block_private) or (local is not None and src in local):
            ev(al, "skip"); continue
        seen[src] = now
        block = bl is not None and (policy is None or policy.allowed())
        extra = "  (observe-only on this network)" if (bl is not None and not block) else ""
        if block:
            try:
                bl.add(src)
            except (RuntimeError, ValueError) as e:
                block, extra = False, f"  (block failed: {e}; next try in {retry}s)"
                seen[src] = now - refresh + retry
        tag = "[BLOCK]" if block else "[would-block]"
        ev(al, "blocked" if block else "would-block")
        log(f"{tag} {src}  (ml p={p:.2f} -> {flow.dst_ip}:{flow.dst_port}){extra}")


def main():
    import joblib
    ap = argparse.ArgumentParser()
    ap.add_argument("-i", "--iface", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--backend", choices=["nft", "xdp", "winfw", "none"], default="none")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--timeout", default="1h")
    ap.add_argument("--threshold", type=float, default=0.9)
    ap.add_argument("--block-private", action="store_true")
    ap.add_argument("--idle", type=int, default=15, help="nfstream idle timeout (s)")
    ap.add_argument("--active", type=int, default=120, help="nfstream active timeout (s)")
    a = ap.parse_args()
    clf = joblib.load(a.model)["clf"]
    bl = None
    if a.backend != "none" and not a.dry_run:
        bl = Blocklist(backend=a.backend, default_timeout=a.timeout)
        bl.setup()
        print(f"[+] {a.backend} enforcement active (timeout {a.timeout})", flush=True)
    else:
        print("[*] DRY-RUN: no blocking, decisions only", flush=True)
    run(a.iface, clf, bl, a.threshold, a.block_private, a.idle, a.active,
        log=lambda m: print(m, flush=True))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[+] detector stopped")
