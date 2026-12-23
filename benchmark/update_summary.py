#!/usr/bin/env python3
"""Summarise update_bench.sh results (results_update/*.csv).

Per (layer, N): bulk load time (mean +/- stdev over reps, and per-entry cost),
single add / delete latency (median and p95 over all ops of all reps), errors.
Writes <dir>/update_summary.csv; --plot also writes two PNGs.
"""
import argparse, csv, glob, os, re, statistics as st

PAT = re.compile(r'^(?P<L>ipt|ipset|nft|xdp)_n(?P<N>\d+)_r(?P<r>\d+)$')
NAME = {"ipt": "iptables (linear)", "ipset": "iptables+ipset",
        "nft": "nftables set", "xdp": "eBPF map (XDP)"}
ORDER = ["ipt", "ipset", "nft", "xdp"]


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="results_update")
    ap.add_argument("--plot", action="store_true")
    a = ap.parse_args()
    data = {}
    for f in glob.glob(os.path.join(a.dir, "*.csv")):
        m = PAT.match(os.path.splitext(os.path.basename(f))[0])
        if not m:
            continue
        d = data.setdefault((m["L"], int(m["N"])), {"bulk": [], "add": [], "del": [], "err": 0})
        with open(f) as fh:
            for row in csv.DictReader(fh):
                us = int(row["us"])
                if row["rc"] != "0":
                    d["err"] += 1
                d[row["op"]].append(us / 1000.0)          # -> ms
    if not data:
        raise SystemExit(f"no results in {a.dir}")

    out = []
    hdr = f"{'layer':<18}{'N':>7}{'reps':>5}{'bulk ms':>16}{'us/entry':>10}" \
          f"{'add med':>9}{'add p95':>9}{'del med':>9}{'del p95':>9}{'err':>5}"
    print(hdr); print("-" * len(hdr))
    for L in ORDER:
        for N in sorted(n for (l, n) in data if l == L):
            d = data[(L, N)]
            b = d["bulk"]; bm = st.mean(b); bs = st.stdev(b) if len(b) > 1 else 0.0
            row = dict(layer=L, N=N, reps=len(b), bulk_ms=round(bm, 2), bulk_sd=round(bs, 2),
                       us_per_entry=round(bm * 1000 / N, 3),
                       add_med=round(st.median(d["add"]), 3), add_p95=round(pct(d["add"], 95), 3),
                       del_med=round(st.median(d["del"]), 3), del_p95=round(pct(d["del"], 95), 3),
                       errors=d["err"])
            out.append(row)
            print(f"{NAME[L]:<18}{N:>7}{len(b):>5}{bm:>9.1f}±{bs:<6.1f}{row['us_per_entry']:>10.2f}"
                  f"{row['add_med']:>9.2f}{row['add_p95']:>9.2f}{row['del_med']:>9.2f}{row['del_p95']:>9.2f}"
                  f"{d['err']:>5}")
    path = os.path.join(a.dir, "update_summary.csv")
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(out[0])); w.writeheader(); w.writerows(out)
    print(f"[+] {path}  (latencies in ms)")

    if a.plot:
        import matplotlib; matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        fig, ax = plt.subplots(figsize=(8, 5))
        for L in ORDER:
            rs = [r for r in out if r["layer"] == L]
            if rs:
                ax.errorbar([r["N"] for r in rs], [r["bulk_ms"] for r in rs],
                            yerr=[r["bulk_sd"] for r in rs], marker="o", capsize=4, label=NAME[L])
        ax.set_xscale("log"); ax.set_yscale("log"); ax.grid(True, which="both", alpha=0.3)
        ax.set_xlabel("Blocklist size N (log)"); ax.set_ylabel("Bulk load time (ms, log)")
        ax.set_title("Bulk load of N entries"); ax.legend(); fig.tight_layout()
        fig.savefig(os.path.join(a.dir, "update_bulk.png"), dpi=130); plt.close(fig)

        fig, axs = plt.subplots(1, 2, figsize=(12, 5), sharey=True)
        for ax, op in zip(axs, ["add", "del"]):
            for L in ORDER:
                rs = [r for r in out if r["layer"] == L]
                if rs:
                    ax.plot([r["N"] for r in rs], [r[f"{op}_med"] for r in rs], marker="o", label=NAME[L])
            ax.set_xscale("log"); ax.grid(True, alpha=0.3); ax.set_xlabel("Base blocklist size N (log)")
            ax.set_title(f"Single-entry {'add' if op == 'add' else 'delete'} (median)")
        axs[0].set_ylabel("Latency per command (ms)"); axs[0].legend(); fig.tight_layout()
        fig.savefig(os.path.join(a.dir, "update_ops.png"), dpi=130); plt.close(fig)
        print("[+] update_bulk.png, update_ops.png")


if __name__ == "__main__":
    main()
