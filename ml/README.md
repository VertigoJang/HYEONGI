# ml — dataset preparation and training

The ML detector uses nfstream statistical flow features (see `hyeongi/features.py`,
57 features). Training and live inference use the **same** feature extraction,
so there is no feature-space mismatch.

## 1. Build a labelled dataset (nfstream + labels)

A flow is labelled attack if its source or destination IP is in the attacker
set. This works two ways:

**Self-generated data (recommended first — labels are exact).** Capture a
benign PCAP and an attack PCAP, then label each whole capture with `--label`:

```bash
python3 -m ml.make_dataset --pcap benign.pcap --label 0 --out benign.csv
python3 -m ml.make_dataset --pcap attack.pcap --label 1 --out attack.csv
```

(If attack and benign come from distinct IPs in one PCAP, label by attacker IP
instead: `--attacker-ip 10.200.0.5`.)

A PCAP does not say which end this host is, and the detectors only act on flows
another host started. `ml.make_dataset` infers it, but in a capture of two hosts
it can pick the attacker. Name this host for lab captures:
`--this-host 10.199.0.1`.

A PCAP is cut into records the way the live detector cuts them (`ml.idle` 15 s,
`ml.active` 120 s; rc63), so a recording and a flow log describe the same kind
of record. If the host's `hyeongi.yaml` changes the two, pass `--idle` and
`--active`.

A recording of a port scan is one flow per probe: a single SYN scan of all ports
is over a hundred thousand one-packet flows. `--max-per-source 500` keeps at
most that many rows of each input, picked at random with a fixed seed, so one
recording does not outweigh the rest of the training data (rc62).

Why 500: counted on the 18 recordings of 2026-12-12 to 12-15 (rows another host
started, `--dir in --part start`). They are 137290 rows, 1591 of them different
from one another, and one scan of all ports is 133396 of the rows and 5 of the
different ones. With 500 the recordings are 3326 rows and keep 1571 of the 1591;
with 200 they keep 1236, with 1000 they keep 1590 and the three scan recordings
are 62 % of the rows instead of 45 %. The benign rows of the same kind were 3330.
This is a count of rows, not a result of a model: what the limit does to
detection and to false positives is still to be measured.

**Leave out stretches of time.** When the host's network was faulty, somebody
probed it by hand or another job filled the link, the rows of that time are not
what the data is meant to show. List the stretches in a file, one per line
(start, end, why; local time unless the time has a UTC offset) and pass it with
`--exclude-windows` to every call that makes a dataset (rc66):

```
2026-12-13 20:30  2026-12-13 21:24  mini PC: packets marked EF were not delivered
2026-12-16 00:30  2026-12-16 01:06  the same again
```

```bash
python3 -m ml.make_dataset --flows "/var/lib/hyeongi/flows/*.csv" --label 0 --dir in --part start \
    --exclude-windows ~/hyeongi-data/exclude-windows.txt --out benign-in.csv
```

A row is left out when it overlaps a window at all. The rows left out are
printed per window; a window with 0 rows is marked, so a mistyped date shows.

**CIC-IDS2017 (optional, broader coverage):** download the PCAPs and label by
the documented attacker IPs. Note: external attacks are NAT'd through the
firewall and appear in victim-side captures as `172.16.0.1`.
Attackers: Kali `205.174.165.73`, Win `205.174.165.69/70/71`; NAT `172.16.0.1`.

```bash
python3 -m ml.make_dataset --pcap monday.pcap --pcap wednesday.pcap \
    --attacker-ip 205.174.165.73 172.16.0.1 --out flows.csv
```

**Split by network.** Flow logs since 3.0.0rc34 carry a `net` column (the name
given with `sudo hyeongi name-here home`, else a salted `gw-xxxxxxxx`, else
`unknown`). Keep or drop networks, and tag rows that have none (PCAPs, older
logs) with `--set-net`:

```bash
python3 -m ml.make_dataset --flows "/var/lib/hyeongi/flows/*.csv" --label 0 --net home --out home.csv
python3 -m ml.make_dataset --flows "/var/lib/hyeongi/flows/*.csv" --label 0 --exclude-net home --out other.csv
python3 -m ml.eval --model model.joblib --data other.csv --data attack.csv --by-net
```

`--by-net` prints FPR and TPR per network at `--threshold` (default 0.90), so
over-flagging that comes from one network shows up as such.

**Direction matters.** The detectors only act on flows another host started.
Build benign data from those (`--dir in`), and split by time rather than by
random flows (flows of one session are near-identical). Since rc46 the logs
also say which `part` of a connection a record is, and the ML detector only
judges records in which a connection starts (`--part start`). In logs written
before rc46 the later pieces of this host's own connections are marked "in";
`ml.make_dataset` works `part` and `dir` out again for such rows (rc48), so a
dataset built from them says who really started each connection. `--no-replay`
keeps what the logs say.

```bash
python3 -m ml.make_dataset --flows "/var/lib/hyeongi/flows/flows-202611[01]*.csv" --label 0 --dir in --out benign-train.csv
python3 -m ml.make_dataset --flows "/var/lib/hyeongi/flows/flows-2026112*.csv"   --label 0 --out benign-eval.csv
python3 -m ml.eval --model model.joblib --data benign-eval.csv --by-dir
```

**Where do false positives come from?** On held-out benign flows (and,
optionally, attack flows):

```bash
python3 -m ml.fp_report --model model.joblib --data benign-eval.csv --data attack-eval.csv
```

It lists false positives by service and network, compares flow sizes of benign
flows the model passed, benign flows it flagged and attacks, and says when the
model is using "small flow" as the attack signal.

## 2. Train

```bash
python3 -m ml.train --data benign.csv --data attack.csv --out model.joblib
python3 -m ml.eval --model model.joblib --data benign-eval.csv --data attack-eval.csv --record eval.json
```

**Keep what a number rests on (rc49).** `ml.train` writes `model.joblib.train.json`
next to the model: every data file with its sha256 and row counts, the split, the
result on the held-out part and the sha256 of the model file. The record is also
stored inside the model file (without directories and network names), so
`ml.eval` can tell when it is given a file the model was trained on; it compares
whole files only. `ml.eval --record FILE` keeps the result with the sha256 of the
model and of each data file. Quote a false-positive or detection rate together
with that file.

`ml.eval` and `ml.fp_report` count on the rows a live detector acts on: a
connection starts in the row and this host did not start it. `ml.train` learns
from every row it is given: it warns when the data holds rows started by this
host, later pieces of a connection or rows without a known direction, and keeps
the counts in the training record (rc64). Make the datasets with `--dir in
--part start`.

**Rows and different rows (rc51).** Many rows can be the same row many times:
a scan is thousands of one-packet flows with identical features. `ml.train`
prints how many different rows each class has and how many held-out rows are
the same as a training row; on those the held-out result says nothing new.
Datasets keep the input file (`source`) and the time (`first_ms`) of every row;
hold out whole captures or a later period, and look at them one by one with
`ml.eval --by-source`.

## 3. Detect live (feeds the shared blocklist)

```bash
sudo python3 -m hyeongi.ml_detector -i eth0 --model model.joblib --dry-run
sudo python3 -m hyeongi.ml_detector -i eth0 --model model.joblib --backend nft --threshold 0.9
```

Requirements: `pip install nfstream scikit-learn joblib` (nfstream needs
libpcap). Live capture needs root.
