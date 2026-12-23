# The collecting host and its client

Reference copies of what runs beside hyeongid on the mini PC that collects
(Debian 13) and on the laptop that talks to it. The install scripts install
nothing of this; the copies are for reading and for setting up a second host.
Addresses are examples (192.0.2.0/24): put your own in before use. Certificates,
keys and notification settings are not in the repository.

| here | on the host | what it does |
|---|---|---|
| `systemd/hy-autodeploy.*`, `sbin/hy-autodeploy` | `/etc/systemd/system`, `/usr/local/sbin` | every 30 minutes: fetch main, run the tests in a second clone, fast-forward, restart hyeongid, roll back if it does not stay up. `/etc/hy-autodeploy.hold` stops it |
| `systemd/hy-suricata-update.*`, `sbin/hy-suricata-update` | same | once a day: new Suricata rules, a reload when they changed |
| `systemd/hy-quality.*` | `/etc/systemd/system` | every night: `hyeongi quality` for yesterday |
| `systemd/hy-ef-probe.*`, `sbin/hy-ef-probe` | as the first row | every 2 minutes: a log line when EF-marked packets stop getting out |
| `systemd/hy-wifi-watchdog.*`, `sbin/hy-wifi-watchdog` | as the first row | every 2 minutes: reconnects Wi-Fi when the gateway does not answer |
| `systemd/hy-gen-*.service`, `bin/hy-gen-https`, `bin/hy-gen-udp` | `/etc/systemd/system`, `/usr/local/bin` | targets for benign traffic: static files on 8080 and on 8443 (TLS), UDP answers on 8053 |
| `logrotate/*` | `/etc/logrotate.d` | 1 MB, three old files, for the four logs |
| `client/hy-gen.py`, `client/hy-gen.service` | `~/.local/bin`, `~/.config/systemd/user` | the laptop's generator of benign connections to those targets (`HY_GEN_HOST`, `HY_GEN_NET`) |
