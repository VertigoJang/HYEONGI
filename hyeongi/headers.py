"""How long the header captures stay (config capture.headers_keep_days).

hyeongi-capture keeps its files under a size (install-capture.sh); on a host
that collects for weeks they would also stay for ever. With headers_keep_days
set, hyeongid removes those last written longer ago than that, and leaves the
newest alone: tcpdump may still be writing it. 0 keeps them all.
"""
import glob, os, time

from hyeongi.collect import DATA


def prune(days, directory=DATA, now=None):
    """Remove benign*.pcap* in `directory` older than `days` days. Returns their paths."""
    if not days or days <= 0:
        return []
    aged = []
    for p in glob.glob(os.path.join(directory, "benign*.pcap*")):
        try:
            aged.append((os.path.getmtime(p), p))
        except OSError:
            continue
    aged.sort()
    cutoff = (time.time() if now is None else now) - days * 86400
    gone = []
    for t, p in aged[:-1]:
        if t >= cutoff:
            break
        try:
            os.remove(p)
            gone.append(p)
        except OSError:
            continue
    return gone
