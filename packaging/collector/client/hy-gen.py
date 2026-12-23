import csv, http.client, math, os, random, re, socket, ssl, struct, subprocess, sys, threading, time

HOST = os.environ.get("HY_GEN_HOST", "192.0.2.33")
NET = os.environ.get("HY_GEN_NET", "192.0.2.")
USER = os.environ.get("HY_GEN_USER", "hyeongi-debian")
PORT = int(os.environ.get("HY_GEN_PORT", "8080"))
TLS_PORT = int(os.environ.get("HY_GEN_TLS_PORT", "8443"))
UDP_PORT = int(os.environ.get("HY_GEN_UDP_PORT", "8053"))
CA = os.path.expanduser("~/.config/hy-gen/tls.crt")
TLS_SHARE = 0.6         # most web traffic is TLS
KEY = os.path.expanduser("~/.ssh/hy_gen_ed25519")
STATE = os.path.expanduser("~/.local/state/hy-gen")
LOG = os.path.join(STATE, "actions.csv")
SSH = ["ssh", "-F", "none", "-i", KEY, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
       "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8",
       "-o", "UserKnownHostsFile=" + os.path.expanduser("~/.ssh/known_hosts"), USER + "@" + HOST]
UAS = ["Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0", "curl/8.11.0", "Wget/1.25.0",
       "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) Safari/604.1", "python-requests/2.32"]


def logu(a, b):
    return int(math.exp(random.uniform(math.log(a), math.log(b))))


def at_home():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((HOST, 9))
        return s.getsockname()[0].startswith(NET)
    except OSError:
        return False
    finally:
        s.close()


def listing():
    c = http.client.HTTPConnection(HOST, PORT, timeout=15)
    try:
        c.request("GET", "/")
        body = c.getresponse().read().decode("utf-8", "replace")
    finally:
        c.close()
    return re.findall(r'href="([A-Za-z0-9._-]+)"', body)


def reading_pause():
    """Time between two pages on one connection: mostly seconds, sometimes a
    person reading for a minute (the server keeps the connection open)."""
    if random.random() < 0.12:
        return random.uniform(20, 75)
    return random.uniform(0.2, 8)


def tls_context():
    """The mini PC's own certificate (copied once to CA) is checked when it is
    there; without it the connection is still TLS, only unverified."""
    if os.path.exists(CA):
        return ssl.create_default_context(cafile=CA)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def conn(timeout, tls=None):
    if tls is None:
        tls = random.random() < TLS_SHARE
    if tls:
        return http.client.HTTPSConnection(HOST, TLS_PORT, timeout=timeout, context=tls_context())
    return http.client.HTTPConnection(HOST, PORT, timeout=timeout)


def http_fetch(paths, slow=False, ua=None, method="GET", extra=None, tls=None):
    c = conn(90, tls)
    total = 0
    ua = ua or random.choice(UAS)
    try:
        for i, p in enumerate(paths):
            c.request(method, "/" + p, headers=dict({"User-Agent": ua}, **(extra or {})))
            r = c.getresponse()
            while True:
                b = r.read(65536)
                if len(b) == 0:
                    break
                total += len(b)
                if slow:
                    time.sleep(random.uniform(0.005, 0.25))
            if i < len(paths) - 1:
                time.sleep(reading_pause())
    finally:
        c.close()
    return total


def ssh_run(cmd, data=None, timeout=300):
    r = subprocess.run(SSH + [cmd], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if r.returncode != 0:
        err = r.stderr.decode("utf-8", "replace").strip()[:200]
        raise RuntimeError(f"ssh {cmd.split()[0]} rc={r.returncode} {err}")
    return len(r.stdout) + (len(data) if data else 0), r.stdout


def pages(files):
    return [f for f in files if f.startswith("page-")] or files


def bigs(files):
    return [f for f in files if f.startswith(("file-", "doc-"))] or files


def a_page(files):
    return http_fetch([random.choice(pages(files))], random.random() < 0.2)


def a_browse(files):
    ps = random.choices(pages(files), k=random.randint(2, 7))
    if random.random() < 0.3:
        ps.append(random.choice(bigs(files)))
    return http_fetch(ps, random.random() < 0.2)


def a_download(files):
    return http_fetch([random.choice(bigs(files))], random.random() < 0.3)


def a_browse_parallel(files):
    """A browser opening a page: 2-6 connections at once, each fetching a share
    of the page's parts, plus the favicon the server does not have (404)."""
    ua = random.choice(UAS[:1] + UAS[3:4])
    parts = random.choices(pages(files), k=random.randint(4, 14))
    if random.random() < 0.5:
        parts.append("favicon.ico")
    n = random.randint(2, 6)
    shares = [parts[i::n] for i in range(n)]
    got, errs = [], []

    tls = random.random() < TLS_SHARE                         # one site, one scheme

    def one(share):
        try:
            got.append(http_fetch(share, False, ua, tls=tls))
        except Exception as e:
            errs.append(e)
    ts = [threading.Thread(target=one, args=(sh,)) for sh in shares if sh]
    for t in ts:
        t.start()
        time.sleep(random.uniform(0, 0.05))
    for t in ts:
        t.join(180)
    if errs and not got:
        raise errs[0]
    return sum(got)


def a_revisit(files):
    """Coming back to a page: HEAD or a conditional GET (304, no body)."""
    p = random.choice(pages(files))
    if random.random() < 0.5:
        return http_fetch([p], method="HEAD")
    since = time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime(time.time() - random.randint(60, 86400)))
    return http_fetch([p], extra={"If-Modified-Since": since})


def a_stream(files):
    """Watching or listening: a big file at a steady capped rate, often left
    before the end (the connection is closed with data still coming)."""
    rate = logu(100_000, 3_000_000)
    stop_at = random.random() < 0.6 and logu(200_000, 20_000_000)
    c = conn(90)
    total = 0
    try:
        c.request("GET", "/" + random.choice(bigs(files)), headers={"User-Agent": random.choice(UAS)})
        r = c.getresponse()
        t0 = time.monotonic()
        while True:
            b = r.read(16384)
            if len(b) == 0:
                break
            total += len(b)
            if stop_at and total >= stop_at:
                break
            ahead = total / rate - (time.monotonic() - t0)
            if ahead > 0:
                time.sleep(ahead)
    finally:
        c.close()
    return total


def a_ssh_ls(files):
    return ssh_run("ls")[0]


def a_ssh_get(files):
    return ssh_run(f"get {logu(200, 6000000)}")[0]


def a_ssh_put(files):
    return ssh_run("put", os.urandom(logu(200, 6000000)))[0]


def a_ssh_idle(files):
    return ssh_run(f"idle {random.randint(3, 90)}", timeout=200)[0]


WORDS = ["ls", "cd", "cat", "grep", "tail", "less", "vim", "git", "status", "log", "sudo",
         "systemctl", "journalctl", "-f", "-n", "50", "/var/log", "hyeongi", "config.yaml", "top"]


def a_ssh_type(files):
    """Someone typing in a shell: one key per packet, human gaps between keys,
    longer ones between words and lines; the far end echoes it back."""
    p = subprocess.Popen(SSH + ["echo"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL)
    out = []
    reader = threading.Thread(target=lambda: out.append(p.stdout.read()))
    reader.start()
    sent = 0
    end = time.monotonic() + random.uniform(15, 150)
    try:
        while time.monotonic() < end:
            line = " ".join(random.choices(WORDS, k=random.randint(1, 5))) + "\n"
            for ch in line.encode():
                p.stdin.write(bytes([ch]))
                p.stdin.flush()
                sent += 1
                time.sleep(min(random.lognormvariate(-2.1, 0.5), 1.5))
            time.sleep(random.uniform(0.5, 12))
        p.stdin.close()
        p.wait(timeout=30)
    finally:
        if p.poll() is None:
            p.kill()
        reader.join(5)
    if p.returncode != 0:
        raise RuntimeError(f"ssh echo rc={p.returncode}")
    return sent + len(out[0] if out else b"")


def udp_ask(s, want, size):
    s.sendto(struct.pack(">H", want) + os.urandom(max(0, size - 2)), (HOST, UDP_PORT))


def a_udp_query(files):
    """A few small questions and somewhat larger answers, like name lookups."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    got = 0
    try:
        for _ in range(random.randint(1, 6)):
            udp_ask(s, random.randint(60, 300), random.randint(30, 60))
            try:
                got += len(s.recv(2048))
            except socket.timeout:
                pass
            time.sleep(random.uniform(0, 2))
    finally:
        s.close()
    if got == 0:
        raise RuntimeError("udp query: no answer")
    return got


def a_udp_call(files):
    """A voice call: a packet every 20 ms each way for 10 s to 2 min."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setblocking(False)
    size = random.choice([92, 172, 252])
    t0 = nxt = time.monotonic()
    end = t0 + random.uniform(10, 120)
    sent = got = 0

    def drain():
        nonlocal got
        try:
            while True:
                got += len(s.recv(2048))
        except (BlockingIOError, InterruptedError):
            pass
    try:
        while time.monotonic() < end:
            udp_ask(s, size, size)
            sent += size
            drain()
            nxt += 0.02 + random.uniform(-0.003, 0.003)
            wait = nxt - time.monotonic()
            if wait > 0:
                time.sleep(wait)
        time.sleep(0.3)
        drain()
    finally:
        s.close()
    if got == 0:
        raise RuntimeError("udp call: no answer")
    return sent + got


def a_ping(files):
    k = random.randint(1, 10)
    size = random.choice([56, 56, 120, 512, 1400])
    gap = random.choice(["0.2", "0.5", "1"])
    r = subprocess.run(["ping", "-c", str(k), "-i", gap, "-s", str(size), "-W", "2", HOST],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
    if r.returncode != 0:
        raise RuntimeError(f"ping rc={r.returncode}")
    return k * (size + 8)


CLOSED_TCP = [8000, 8008, 8081, 8888, 3000, 5000, 9000, 9090]
CLOSED_UDP = [8054, 3478, 5060, 1194]


def a_missing(files):
    """A link that is gone or a mistyped address: the server answers 404."""
    name = random.choice(["page-%d.html" % random.randint(900, 99999), "index.php", "robots.txt",
                          "apple-touch-icon.png", "old/" + random.choice(pages(files)),
                          random.choice(pages(files)) + "~"])
    return http_fetch([name])


def a_abort(files):
    """A download given up right after it began: the connection is reset, not closed."""
    c = conn(30)
    try:
        c.request("GET", "/" + random.choice(bigs(files)), headers={"User-Agent": random.choice(UAS)})
        got = len(c.getresponse().read(logu(2000, 300000)))
        if c.sock is not None:
            c.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    finally:
        c.close()
    return got


def a_tls_reject(files):
    """A client that does not trust the certificate ends the handshake itself."""
    s = socket.create_connection((HOST, TLS_PORT), timeout=10)
    try:
        name = random.choice(["nas.local", "printer.lan", "example.com"])
        ssl.create_default_context().wrap_socket(s, server_hostname=name).close()
    except ssl.SSLError:
        return 0
    finally:
        s.close()
    raise RuntimeError("tls reject: the certificate was accepted")


def a_refused(files):
    """Something that is not running: one connection to a closed port, refused or unanswered."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(3)
    try:
        s.connect((HOST, random.choice(CLOSED_TCP)))
    except OSError:
        pass
    finally:
        s.close()
    return 0


def a_connect_only(files):
    """A connection opened ahead of time and never used (browsers do this), then closed."""
    s = socket.create_connection((HOST, random.choice([PORT, TLS_PORT])), timeout=10)
    try:
        time.sleep(random.uniform(0.05, 4))
    finally:
        s.close()
    return 0


def a_udp_closed(files):
    """A question to a service that is not there: no answer, or 'port unreachable'."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.5)
    sent = 0
    try:
        s.connect((HOST, random.choice(CLOSED_UDP)))
        for _ in range(random.randint(1, 3)):
            try:
                sent += s.send(os.urandom(random.randint(30, 60)))
                s.recv(2048)
            except OSError:
                pass
    finally:
        s.close()
    return sent


ACTIONS = [(a_page, 18), (a_browse, 10), (a_browse_parallel, 8), (a_revisit, 6),
           (a_download, 8), (a_stream, 6), (a_ssh_ls, 8), (a_ssh_get, 7), (a_ssh_put, 6),
           (a_ssh_idle, 4), (a_ssh_type, 8), (a_udp_query, 6), (a_udp_call, 4), (a_ping, 5),
           (a_missing, 3), (a_abort, 2), (a_tls_reject, 2), (a_refused, 2), (a_connect_only, 2),
           (a_udp_closed, 1)]      # version 5 (2026-12-21): the last six are what ordinary use fails at, about 10%


def hour_factor():
    """A little slower at night, a little faster in the evening (multiplies the mean
    gap). Up to version 3 the night was 3 times slower; measured on 2026-12-12 that
    and the long actions had halved the flows per hour, and volume is what is short."""
    h = time.localtime().tm_hour
    return 1.2 if h < 7 else 1.0 if h < 18 else 0.9


def log(name, nbytes, secs, ok, err=""):
    new = os.path.exists(LOG) is False
    with open(LOG, "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["ts", "action", "bytes", "seconds", "ok", "error"])
        w.writerow([time.strftime("%Y-%m-%dT%H:%M:%S%z"), name, nbytes, f"{secs:.2f}", int(ok), err])


def run(fn, files):
    t = time.monotonic()
    name = fn.__name__[2:]
    try:
        n = fn(files)
        log(name, n, time.monotonic() - t, True)
        return True, n
    except Exception as e:
        log(name, 0, time.monotonic() - t, False, str(e)[:200])
        return False, str(e)[:200]


def selftest():
    if at_home() is False:
        print("FAIL: not on the home network", NET)
        return 1
    bad = 0
    try:
        files = listing()
        print(f"listing ok: {len(files)} files")
    except Exception as e:
        print("FAIL listing:", e)
        return 1
    for fn, _ in ACTIONS:
        ok, n = run(fn, files)
        bad += 0 if ok else 1
        print(("ok  " if ok else "FAIL"), fn.__name__[2:], n)
    try:
        _, out = ssh_run("id")
        locked = b"load average" in out and b"uid=" not in out
        print("restricted key:", "yes" if locked else "NO")
        bad += 0 if locked else 1
    except Exception as e:
        print("FAIL restriction check:", e)
        bad += 1
    print("selftest:", "PASS" if bad == 0 else f"{bad} failed")
    return 1 if bad else 0


def main():
    os.makedirs(STATE, exist_ok=True)
    if "--selftest" in sys.argv:
        return selftest()
    files, active = [], True
    while True:
        if random.random() < 0.06:
            active = active is False
        mean = (10 if active else 90) * hour_factor()
        time.sleep(min(random.expovariate(1 / mean), 600))
        if at_home() is False:
            time.sleep(120)
            continue
        if len(files) == 0 or random.random() < 0.02:
            try:
                files = listing()
            except Exception as e:
                log("listing", 0, 0, False, str(e)[:200])
                time.sleep(60)
                continue
        fn = random.choices([a for a, _ in ACTIONS], weights=[w for _, w in ACTIONS])[0]
        ok, _ = run(fn, files)
        if ok is False:
            time.sleep(60)


if __name__ == "__main__":
    sys.exit(main())
