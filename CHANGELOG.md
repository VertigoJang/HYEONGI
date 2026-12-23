# Changelog

## 3.0.0 (in testing)

**What runs beside the daemon is in the repository**
- rc79: the timers and scripts of the collecting host, the laptop's generator of benign
  connections and two benchmark scripts each existed on one machine only.
  - `packaging/collector/`: reference copies (automatic deploy, Suricata rule update,
    nightly quality count, EF probe, Wi-Fi watchdog, the three traffic targets, the
    generator) with example addresses and no certificate, key or notification setting.
    The install scripts install nothing of it.
  - `benchmark/update_bench.sh`, `update_summary.py`: what updating a blocklist costs
    per enforcement layer (bulk load, single add and delete).
  - Nothing that runs has changed. Tests: 3 more (273).

**The icon in a hoplite's colours**
- rc78: the drawing of rc73 is unchanged; its colours are now those the sources give.
  Helmets and shields are bronze, drawn matte with no highlights (Alcaeus fr. 140 Voigt: a house gleaming with
  bronze helmets; Xenophon, Constitution of the Lacedaemonians 11.3: the bronze shield),
  the horsehair crests are crimson (Iliad 15.535-538: a crest bright with new crimson dye;
  Alcaeus has white ones, the other colour the texts give). The H is crimson by
  convention only: no text gives the colour of a shield's letter. The eyes stay cyan.
  - `assets/hyeongi-256.png` and `assets/hyeongi.ico` are rendered again from the SVG.
  - After updating: `bash packaging/install-desktop.sh` again to refresh the icon in the
    application menu.
  - Tests: 1 more (270).

**How long the header captures stay**
- rc77: a host that collects for weeks kept only the last 1 GB of packet headers of one
  run (a fixed ring of 40 files), however large the cap, and kept files of earlier runs
  for ever.
  - One run's ring is now half of the cap (`HYEONGI_CAPTURE_GB`, default 4), the files
    of earlier runs are cut to the other half before a start: the cap holds without
    the daemon. Takes effect when `install-capture.sh` is run again.
  - Config `capture.headers_keep_days` (default 0 = keep): hyeongid removes header
    captures last written longer ago than that, every ten minutes, never the newest.
  - Tests: 4 more (269).

**The project is called Pyraspis**
- rc76: three places still said HYEONGI where people read the name: the heading of the
  review report (Korean and English) and two lines of the terminal menu (`start / stop`,
  `practice start|end`). They say Pyraspis now. A report written before this keeps its
  old heading until the next review. The messages the commands print are as they were.
  - Tests: 1 more (265).
- rc75: the name people see is Pyraspis, from the Greek pyr (fire) and aspis (the round
  shield of the phalanx): a shield against fire, a firewall. The icon of rc73 shows it.
  - Changed: the app's window title, heading and dialogs; the terminal banner and its
    tagline ("AI Firewall for Your Host: Detect, Block, Review": the order in which it
    works, the review being advisory); the names in the application menu; README and the
    Linux documents; the banner picture.
  - New: the `pyraspis` command, which is `hyeongi` under the new name.
  - Not changed, so that collection goes on undisturbed: the `hyeongi` command, the
    Python package, the services, the paths, the repository address, the Windows side and
    the messages of the terminal commands. HYEONGI was the name until 3.0.0rc74.
  - Tests: 4 more (264; 254 passed, 10 skipped where PySide6 is not installed).

**What a day of collection holds**
- rc74: `hyeongi quality` counts, day by day, what the flow log holds, so that "is the
  collection of normal traffic getting better?" has numbers for an answer.
  - Per day: rows; connections that came in and began in the record (what training
    uses), split into those to a traffic generator's ports, to SSH and the rest; how
    many hosts they came from, how many protocol/port pairs they went to, in how many
    hours of the day; the longest stretch with no row at all; rows inside a practice
    window or an attack recording (0 is clean); the points on which the day is thin.
  - `python3 -m hyeongi.quality --write --yesterday` is what a nightly timer runs; it
    saves `<data>/quality/DAY.json`. Counts and port numbers only, never an address.
  - Config `quality.generator_ports` ("tcp/8080" style) and `quality.thin`.
  - Why: on the mini PC, 1.5 % of the rows are inbound (885 beginnings in three days,
    from 3 hosts, to 5 kinds of port), nearly all of them made by the laptop's traffic
    generator and only while the laptop is on. Whatever is added to widen that needs a
    number to be judged by.
  - Tests: 10 more (260; 250 passed, 10 skipped where PySide6 is not installed).

**New icon**
- rc73: the icon is three hoplites behind their shields (a phalanx), the middle shield
  carrying an H with circuit pads; it replaces the shield with the red H.
  - `assets/hyeongi.svg` is the drawing as it was made (64x64, no background, usable on
    light and dark). The app window, its headline and the Linux desktop entry use it.
  - `assets/make_icons.py` (new) renders the two files that are not text from it:
    `hyeongi-256.png` (README, desktop entry) and `hyeongi.ico` (Windows shortcuts; 16 to
    256 px as PNG entries, 76 kB where the old one was 361 kB). Run it after changing
    the SVG. It needs PySide6, which the app needs anyway.
  - After updating: `bash packaging/install-desktop.sh` again to refresh the icon in the
    application menu.
  - Tests: 2 more (250; 240 passed, 10 skipped where PySide6 is not installed).

**Ollama only while a review needs it**
- rc72: the LLM review can start Ollama before it asks the model and stop it afterwards,
  for a computer where Ollama is not left running.
  - `triage.start_cmd`, `triage.stop_cmd`, `triage.start_wait` (new, default empty, empty,
    45): run without a shell around a review that asks the model; the stop command is run
    whatever the outcome, also when the start failed. With no `start_cmd` nothing changes.
  - Both are always run, also when Ollama already answers: whoever started it may stop it
    in the middle of the review. They are therefore meant for a unit of HYEONGI's own that
    the Ollama service is needed by (`StopWhenUnneeded=yes` on the service, one such unit
    per program), not for the service itself. docs/services.md, "LLM 검토와 Ollama".
  - `hyeongi ctl triage check` (`python3 -m hyeongi.triage --engine-check`): start, does
    Ollama answer, is the model there, stop. Asks the model nothing.
  - The journal now says when the model was asked. hyeongid logged the last line of a
    review only ("wrote the report"), so a week of the journal could not tell whether the
    model had been asked once or never; the review keeps only its last report. Lines with
    "llm:" (asking, started, statistics, stopped) and Ollama errors are logged as well.
  - Tests: 12 more (248; 239 passed, 9 skipped where PySide6 is not installed).

**The app: new look, and the buttons act on the IP that was selected**
- rc71: the status tab says the state in one headline, and the grid is a grid of tiles.
  - Headline (hero) across the top of the status tab: the words of the pill in the
    header, large and in the state's colour, with one sentence on what the state means
    (`HERO_SUB`; a test fails if a state is added without its sentence).
  - Tiles in four columns and two widths: today's alerts and the training data are the
    wide ones with the large numbers. Rounder corners, a lighter edge, a highlight under
    the pointer.
  - The grey sentence under each number moved into the tile's tooltip; a small "i" at
    the tile's top right says there is one. `card().note.setText(...)` is still what the
    code calls: the label is kept, hidden, and hands its text to the tooltip.
  - Tooltips: come up after 0.25 s (Qt's 0.7 s), wrap at a fixed width, have an accent
    edge. Every button says what it does (which ones ask first, which act at once), and
    a table cell shows its full text, which the table cuts short.
  - Drop-downs (the interface list when recording a practice) and menus: an arrow of
    their own (`assets/chevron-down.svg`), an accent edge when open, rows 28 px high
    with the selected one filled.
  - Window 1080x880 (was 1040x720). Unchanged: every action and every question.
  - Tests: 4 more (236; 227 passed, 9 skipped where PySide6 is not installed).
- rc70: the window was restyled in a separate design session and checked against the
  list of names the logic leans on before it came back.
  - Fixed: the tables kept the selection on a row number. The app refills them every
    three seconds, and a new first row moved every IP one row down, so the selected row
    then held another IP. "Unblock the selected IP" asks no question and would have
    unblocked that other IP; block and "add to exceptions" name the IP in their question.
    Now the selection follows the IP (for an alert, the whole row), and when that IP has
    left the table nothing is selected and the buttons ask to select one.
  - Look: darker surfaces in three steps with hairlines, one accent colour, state
    colours as low-saturation pills in the tables, fixed-width digits for IPs, counts,
    times and rule IDs (JetBrains Mono, D2Coding, ... or the system's fixed font), rows
    30 px high. Status tab: four number cards, the two switches, services. A short
    window scrolls instead of clipping. Window 1040x720 (was 980x680).
  - New, read-only: a drawer at the right of the "blocks, alerts" tab shows the selected
    row in full (the reason and the alert text are cut short in the table).
  - Unchanged: every action, every question and warning, the keys read from the status
    file, the arguments given to `hyeongi ctl`, the three-second refresh. The action
    methods are identical to rc69 character for character. No new package.
  - Tests: 9 more (232). Six open the window on Qt's offscreen platform and are skipped
    where PySide6 is not installed (226 passed, 6 skipped on a host without a desktop).

**Suricata's own events and informational rules do not block**
- rc69: an alert that is on no list leads to a block. The lists were filled for Snort
  (its decoder, stream and protocol inspectors, pings, sweeps); for Suricata they held
  one rule (rc60). Counted over one week of both test machines (laptop 12,316 alerts,
  mini PC 2,002): on the laptop eight rules could block, 32 sources; none on the mini PC.
  Six of the eight were Suricata's own events, 30 of the sources: STREAM Packet with
  invalid timestamp (16 sources), STREAM excessive retransmissions (9), HTTP Response
  excessive header repetition (6), QUIC failed decrypt (5), two more STREAM rules (1
  each). The other two were ET INFO Packed Executable Download and ET HUNTING SUSPICIOUS
  Dotted Quad Host MZ Response (1 each). None was an attack on the host.
  - `ids.ignore_ranges` (new, default `["1:2200000-2299999"]`): rule ranges written
    "gid:first-last" that never lead to a block. The default is the range of the rules
    Suricata ships for its own events. Treated like `ignore_gids`: not blocked on, not
    put before the LLM review, counted there as skipped, kept in the alert file.
  - `ids.review_prefixes` (new, default `["ET INFO", "ET HUNTING"]`): rules whose message
    starts with one of these never block on their own; they are shown and reviewed.
  - Both apply on hosts already installed: their config files do not name the two keys,
    so the defaults are used. Set either to `[]` for the behaviour before.
  - Attack signatures block as before (ET SCAN, ET DOS, ET P2P, HYEONGI's own rules, ...).
  - Not done: other ET Open sets were not judged (ET POLICY, ET USER_AGENTS,
    ET FILE_SHARING, ...). On the test machines their sources were this host or the
    home network, which is never blocked, so nothing is known yet of what they do with
    sources outside.
  - Tests: 26 more (223).

**The app and the terminal name the IDS that is really there**
- rc68: `hyeongi-ids` is the unit of the Snort 3 that HYEONGI runs itself. On a host
  whose alerts come from Suricata there is no such unit, and the service list of the
  app, `hyeongi stats` and `hyeongi services` said "hyeongi-ids: not installed" and
  nothing of the Suricata that was running. It read as if a part of HYEONGI had been
  removed.
  - On such a host (no `hyeongi-ids` unit, `ids.alert_file` is an `eve.json`) the lists
    show `suricata` with its state in place of `hyeongi-ids`, and say what it is: not
    installed by HYEONGI, left running by practice mode and by `hyeongi stop`.
  - `hyeongi services` asks the same list as the app (`python3 -m hyeongi.status
    --services`); it printed the four unit names with systemd's own words before.
  - `hyeongi logs` follows the IDS that is there (`hyeongi-ids`, `suricata`, or only
    hyeongid); it named `hyeongi-ids` always.
  - `hyeongi start` and `hyeongi stop` say that Suricata is not theirs to start or stop.
  - The app's practice-mode line says that Suricata keeps running on purpose and that
    the review leaves the alerts of the practice out (rc67).
  - A host with the Snort unit shows what it showed. A host with neither still shows
    `hyeongi-ids` as not installed.
  - Not done: the Windows lists (they already name `hyeongi-suricata`); the app itself
    has no automatic test.
  - Tests: 13 more (197).

**The LLM review leaves the alerts of a practice out**
- rc67: practice mode stops HYEONGI's own services. An IDS that HYEONGI did not install
  (Suricata writing `ids.alert_file`) keeps running and keeps writing alerts about the
  practice attack. The bridge that blocks on alerts reads only what is written after it
  starts, so those alerts never led to a block. The LLM review, however, reads the alerts
  of the last hour: one that ran after `practice end` reviewed the practice as an attack
  on this host.
  - The other IDS is still left running, now on purpose: its alerts about a practice
    attack are evidence for judging the recording. `practice start` says so.
  - The review leaves out the alerts raised during a practice, in the newest-N window and
    in the per-IP evidence, and says how many (terminal and report). They stay in the
    alert file. `python3 -m hyeongi.triage --include-practice` reviews them as before.
  - A practice is the time from a `start` line to the next `end` line in `practice.log`,
    and the one going on now up to now. A `start` line with no `end` that is not the
    practice going on now is not used: its end is not known.
  - An alert whose time cannot be read stays in the review. If the practice times cannot
    be read at all, the review runs as before and says so.
  - Not done: no margin after `practice end`; an alert an IDS raises later about a
    practice connection is reviewed.
  - Tests: 14 more (184).

**Stretches of time can be left out of a dataset**
- rc66: twice (2026-12-13 20:43 and 2026-12-16 00:31) the mini PC stopped delivering the
  packets it sent with the EF mark (TOS 0xb8), until it was rebooted half an hour later.
  Its SSH server marked its packets that way, so every SSH connection to it hung after
  the greeting; unmarked traffic went through. Counted in the header captures of both
  ends for 2026-12-16: 193 marked packets sent, 0 arrived; all 597 unmarked ones arrived;
  nothing was lost in the other direction. HYEONGI dropped nothing (the XDP counters
  were 0), and no packet it received is missing from the flow logs. But the SSH rows of
  those stretches are connections that hang and retransmit: no attack, and not what
  ordinary traffic looks like either. The cause is not known.
  - `ml.make_dataset --exclude-windows FILE` leaves out the rows that overlap a time
    window listed in FILE (first packet to last packet of the row). One window per line:
    start, end, then why. A time without a UTC offset is local time. Applied after the
    network, direction and part filters and before `--max-per-source`.
  - The rows left out are printed per input and per window, and a window that matched no
    row is marked, so a mistyped date is seen.
  - A file that cannot be read stops the run before anything is written, naming the line.
  - Nothing changes without the option. Which stretches to leave out is the user's list,
    kept outside the repository.
  - Not done: a window applies to every input of the call, not to one host.
  - Tests: 10 more (170).

**The detector no longer judges what a neighbour says to everyone**
- rc65: the ML detector judged every record in which a connection starts and whose
  source is not this host. That includes a neighbour's multicast and broadcast (mDNS,
  SSDP, DHCP): the destination is not this host either, the flow logs give such a row no
  direction, and data made with `--dir in` has none of them. So the model was asked about
  a kind of row it was never shown (left open in rc64).
  - A flow to a multicast address, to the unspecified address or to 255.255.255.255 is
    not judged, nor one to an IPv4 address that ends in .255 and is not this host's own
    (a directed broadcast; the netmask is not in a flow, so this is the form only).
    Told from the destination address itself, not from the list of this host's
    addresses: a connection to this host is judged as before, also in the minute after
    the laptop changed networks.
  - Such flows are still written to the flow logs, and Suricata still sees them.
  - A host that collects without a model (the mini PC) does nothing different.
  - Still judged though no training row is like them: a flow between two other hosts
    that this host happens to see.
  - Tests: 19 more (160).
- rc65: `--max-per-source`: the examples say 500 instead of 2000. Counted on the 18
  recordings so far (2026-12-12 to 12-15), rows another host started: 137290 rows, 1591
  different ones; one scan of all ports is 133396 rows and 5 different ones. With 500:
  3326 rows, 1571 of the 1591 different ones; with 200: 1236; with 1000: 1590, and the
  three scan recordings are 62 % of the rows instead of 45 %. The benign rows of the
  same kind were 3330. A count of rows only: what the limit does to a model is not
  measured yet, and a scan recording stays a few different rows many times over.
- rc65: docs/testing.md lists the test files added since rc57 that were missing there.

**Training says when its data holds rows the detector never judges**
- rc64: `ml.train` learns from every row it is given. Leaving out the flows this host
  started and the later pieces of a connection is done by `ml.make_dataset --dir in
  --part start`; without the two options nothing warned. Seen on the two recordings made
  on the home network on 2026-12-13 (laptop to the mini PC): of 2044 rows, 18 had no
  known direction, and 3 of those were labelled attack only because the laptop's address
  was in them (pieces of its SSH session from before the recording, and one multicast
  packet). With `--dir in` all 18 are gone.
  - `ml.train` counts, per class, the rows started by this host, the later pieces of a
    connection and the rows without a known direction, prints a warning with the command
    that leaves them out, and keeps the counts in the training record (`not_judged`).
    Data without a `dir` or `part` column is named as such. It is a warning: the model is
    still trained.
  - `practice record stop` printed the command for making the dataset with `--dir in`
    only; it now has `--part start` too, like the example in ml.make_dataset.
  - Still open: the live detector judges a neighbour's multicast flow (a connection
    starts in it and the source is not this host), while data made with `--dir in` has
    no such row.
- rc64: `hyeongi practice status --exit-code` for a script that must not run during a
  practice: 0 = not in practice mode, 3 = practice mode, 2 = it cannot be told (the state
  file is there but cannot be read as a practice state). Anything but 0 means "do not
  run". Without the option the exit code is 0 as before, so nothing that calls
  `practice status` today changes.
  - Tests: 15 more (141).

**Attack data cut the way the detector cuts it**
- rc63: nfstream ends a flow record after `idle` seconds without a packet and cuts one
  every `active` seconds. The live detector runs with ml.idle 15 and ml.active 120, and
  the flow logs (the benign data) are its records. `ml.make_dataset` read PCAPs (the
  attack data) with nfstream's own defaults, 120 and 1800. So a recorded connection of
  ten minutes was one row with ten minutes of packets, while the detector would only
  ever judge its first two minutes, and no benign row could be longer than 120 s: the
  two classes differed in a way that has nothing to do with attacks, and a model could
  learn "long means attack" from it. Found while counting the flows of the recordings
  of 2026-12-13 (a slowed-down web scan: 12 connections over 589 s).
  - `ml.make_dataset` reads PCAPs with ml.idle and ml.active of the configuration
    defaults; `--idle` / `--active` change them, and the line printed for a PCAP names
    the two. Flow logs are not touched: they were cut by the detector already.
  - Datasets made from PCAPs before this must be made again. None had been used for
    training since the recordings of 2026-12-12.
  - Not measured yet: how much the rows of the recordings change.
  - Tests: 2 more (126).

**Attack data: one scan recording no longer outweighs everything else**
- rc62: the first recording on the isolated lab network (2026-12-12, an nmap SYN scan of
  the 1000 common ports and then of all 65535) was 133992 packets and became 133396
  flows, every one labelled attack: a SYN scan is one packet per probe, and each probe is
  a flow of its own. The benign inbound flows collected so far are a few hundred. Put
  together, nearly all of the training data would be one kind of one-packet flow, which
  feeds the bias found in November (small flows of one or two packets judged as attacks).
  `class_weight="balanced"` in ml.train evens out attack against benign, not one kind of
  attack against the others.
  - `ml.make_dataset --max-per-source N` keeps at most N rows of each input (each PCAP or
    flow file), picked at random after the other filters. The seed is fixed, so the same
    command gives the same rows. The line printed for the input says how many were kept.
  - Nothing changes without the option.
  - Not measured yet: what N should be, and how much the limit changes the model.
  - Tests: 2 more (124).

**Practice mode on a host without the Snort unit**
- rc61: `hyeongi-ids` is Snort's unit; a host whose alerts come from Suricata has none
  (the Debian test machine never had one, the test laptop's was removed on 2026-12-10).
  On the laptop that evening `practice start` reported "not fully stopped: hyeongi-xdp,
  hyeongid, XDP pins": its one `systemctl stop` named the missing unit with the others,
  and its output was thrown away. `practice end` then failed two checks: it wanted
  `hyeongi-ids` to be active, and the flow log from before the practice had changed,
  because the daemon that should have been stopped went on writing to it once collection
  resumed. No data was mixed: collection was paused, and nothing was attacked.
  - Practice mode stops, starts and checks only the units installed on this host, and
    lists the others as "not installed". When Snort's unit is missing it also says that
    the program writing the alert file is not HYEONGI's and keeps running.
  - What systemctl complains about is shown instead of dropped.
  - `hyeongi start` / `stop` name only installed units too, and `start` no longer
    prints a warning for a unit that is not installed.
  - Still open: practice mode does not stop Suricata, and nothing watches it on a host
    without its own monitoring.
  - Tests: 6 more (122).

**Suricata: the first rule that would have blocked servers this host asked**
- rc60: the lists of alerts that never block were made with Snort; its numbers mean
  nothing to Suricata rules, so with Suricata every alert from a public source led to
  a block. Two days of dry-run on both test machines (2026-12-08 to 12-10): 71 and 423
  would-blocks, every one from `1:2016150` "ET INFO Session Traversal Utilities for NAT
  (STUN Binding Response)". The source of that alert is the STUN server answering this
  host (port 3478; the same servers on both machines, which both run Tailscale), so
  with `enforce: true` those servers would have been blocked for an hour at a time.
  - `1:2016150` joins the default `ids.ignore_rules`; the triage still sees the alert.
    Installed configs keep their own list: add "1:2016150" there.
  - This is one rule seen in two days, not a review of ET Open. Before turning
    `enforce` on with Suricata, count the would-blocks per rule in the daemon log.
  - selftest.sh failed "hyeongi-ids installed but not active" forever after
    use-suricata.sh, which disables the Snort unit and leaves its file. A disabled unit
    whose alerts are read from another file is now reported as switched off, not as a
    failure. Still a failure: the unit is enabled, or the alert file is Snort's.
  - Tests: 4 more (116).

**Where it has been checked**
- rc59: docs only. README and docs/linux.md said RHEL 10.2 and 10.3 were the only
  environments checked; docs/testing.md listed Debian and Arch as VirtualBox tests still
  to do. Both run on real hardware by now: Debian 13 on the mini PC (collecting since
  2026-12-08) and an Arch-based laptop (Omarchy). selftest.sh on 2026-12-10: Debian 20
  pass, 1 warn (no Ollama), 0 fail; Omarchy 22 pass, 0 fail. docs/testing.md says what
  "checked" covers and what it does not: `enforce: false` only, no nftables enforcement
  and no native XDP on these two. openSUSE and Windows are still untested.

**Suricata on Arch: the install hint and the alert test were wrong**
- rc58: no change to detection or blocking; an installer hint, the docs and a test.
  Found while putting Suricata on the test laptop (Omarchy, BlackArch repository
  enabled, 2026-12-10).
  - `use-suricata.sh` without Suricata answered `sudo pacman -S --needed suricata`.
    Arch's own repositories have no such package; with BlackArch enabled the command
    installs BlackArch's 6.0.20 (end of life, no systemd unit). The hint is now the
    AUR one, `yay -S aur/suricata`, with the reason for the `aur/` prefix.
  - docs/linux.md: the Arch steps as they worked (AUR build, interface,
    suricata-update, config test, service and update timer), that the AUR helper does
    not update a package it takes for a repository one, the -debug packages, the
    memory Suricata used (about 480 MB with ET Open).
  - docs/testing.md: the alert test asked for `http://testmynids.org/uid/index.html`.
    That address answered with an ordinary web page (2026-12-10), so no alert. The test
    is now one UDP packet with `uid=0(root)` to 192.0.2.1 (RFC 5737): no outside site.
    The source is this host, so hyeongid logs `[skip]` and the report shows 1 alert and
    0 IPs to block; the page says what that does and does not prove.
  - Tests: 3 more (112).

**Flow logs: no silent loss of training data; scrub during a practice**
- rc57: the flow logs are the training data, and the oldest of them were deleted
  without a word once all of them took more than `capture.keep` full files.
  - Every deletion is logged by hyeongid and listed in `<flows dir>/pruned.log`
    (time, file, bytes, keep).
  - `keep: 0` deletes none, for a host that only collects (the mini PC has 100 GB free).
  - New `capture.min_free_mb` (default 2048): with less free disk than that, no rows
    are written until there is room again; hyeongid says when it stops and when it goes
    on, with the number of flows not logged. Old logs are not deleted for it: what
    filled the disk may be something else, and they are the data.
  - FlowLogger's own default for `keep` was 40, the config's 100; both are 100 now
    (the daemon always passed the config's value).
- rc57: `practice scrub` during a practice made `practice end` fail two checks: scrub
  rewrites the file, so it looked changed and "written during the practice" (test
  laptop, 2026-12-09: a scrub 3 minutes into the practice). In practice mode scrub
  now notes in practice.json how it left each file, and `end` counts such a file as
  unchanged while it is exactly that (time and size). Written after scrub, it still
  fails.
  - Tests: 6 more (109).

**XDP at boot with a USB Wi-Fi stick**
- rc56: `hyeongi-xdp` failed at every boot on the mini PC (Debian 13, USB Wi-Fi
  stick, generic XDP): network-online.target was reached 6 s before the stick's
  interface existed, and `bpftool net attach` answered "invalid devname". Attached by
  hand a minute later it worked. Laptops with built-in Wi-Fi did not show it, the
  interface is there early.
  - `hyeongi.xdp load` waits up to 60 s for the interface (`/sys/class/net/<iface>`),
    says once that it waits, and gives up with the reason and the config key to check.
    An empty interface is refused with the same hint.
  - The unit tries a failed load again after 10 s (Restart=on-failure), at most 5
    times in 5 minutes, so a stick that needs longer still ends up attached.
  - Why it matters before enforcement is on: with `enforce: true`, hyeongid exits
    with status 2 when the XDP backend is not loaded and is not restarted then
    (RestartPreventExitStatus=2), so a failed XDP unit at boot would have left
    HYEONGI without its daemon.
  - An installed unit is a copy: run `sudo bash packaging/install-xdp.sh --iface IF
    --mode generic` again after pulling, to get the new one.
  - Tests: 4 more (103).

**Recording a practice as attack data**
- rc55: the app has the recording as a button, and looking needs no root.
  - "실습 데이터 모으기" is shown only while practice mode is on. It asks for the
    attack's name, the lab's interface (the loopback and the interfaces HYEONGI watches
    are not offered), the attacker (this host's address on that interface is filled in)
    and the victims, and runs `practice record` through pkexec like the other buttons.
    While a recording is going on the button ends it and shows what `record stop` printed.
  - `hyeongi practice status` and `hyeongi practice records` no longer ask for root:
    they only read. rc54's README already showed `records` without sudo, and it was
    refused.
  - The button was checked with Qt's offscreen platform only, not on a desktop.
  - Tests: 3 more (99).
- rc54: `hyeongi practice record NAME -i IFACE [--attacker IP] [--victim IP ...]`,
  `practice record stop`, `practice records`. Attack data had to be captured by hand
  (tcpdump, then remembering who attacked whom); the lab data of 11-12 came to 43
  different rows, and a first hand-made round on 12-01 showed what a few minutes of
  practice give (236 different rows, most of them from the one attack that talks to a
  service).
  - Only while practice mode is on: HYEONGI is stopped then and collects nothing, so a
    recording cannot mix with the benign data. It goes to `<data>/attack/`, apart from
    the flow logs and the header capture.
  - Packet headers only (tcpdump, 128 bytes a packet, like `hyeongi-capture`), and a
    note next to each capture: name, interface, time, attacker and victims. `record
    stop` prints the `ml.make_dataset` line that turns the capture into attack rows.
  - An interface HYEONGI watches (config `ml.iface`, `xdp.iface`) is refused: it
    carries this host's ordinary traffic and its neighbours'. `--allow-watched`
    overrides.
  - `practice end` stops a recording that is still going on, before it starts HYEONGI.
- Not tested on a real system: the tests use a stand-in for tcpdump.
- Tests: 9 more (96).

**Probes without a SYN**
- rc53: FIN, NULL and Xmas scans are judged again. Since rc46 a TCP record without a
  SYN whose start was not seen is "mid" and is not classified, which left out every
  probe that is sent without a SYN. Such a record now counts as a start by its source
  when its source's packets can belong to no connection: none of them carries SYN, ACK
  or RST (`flowpart.belongs_nowhere`; once a connection exists every segment carries
  ACK). A record of a connection whose starter is known stays that connection's.
  `ml.make_dataset` reads older logs and PCAPs the same way.
- Not covered: an ACK scan. Its packets carry ACK, like a late packet of a connection
  this run did not see start; taken one record at a time the two look alike. Judging
  every unanswered record without a SYN was tried on the laptop's logs first: it would
  have added 115 benign records in 11 days, 42 of them from web servers (ports 443 and
  80), all with ACK. Snort's port_scan inspector is the detector for scans that only
  show as many ports from one source; whether it reports ACK scans here is not tested.
- What the present model says about such records is not known: its attack data has
  SYN scans and floods only.
- Tests: 3 more (87).

**Whose addresses are this host's**
- rc52: `ml.make_dataset` has to find this host's addresses itself for inputs without
  a `dir` column (logs before rc37, PCAPs). Three corrections.
  - A multicast or broadcast address could be taken for this host's: the group address
    neighbours announce themselves to is in more flows than any host. Every such
    announcement then counted as a connection from outside ("in"). In the laptop's
    logs this happened with 9 addresses in 72 files and made 96 of 1,310 "in" starts.
    Now only flows between two real addresses decide whose capture it is, and a
    neighbour's announcement has no direction.
  - An address this host used only briefly (another network for a moment, an IPv6
    address) was missed, and its connections had no direction. A second step adds the
    addresses that talk TCP with three or more others in flows of none of the addresses
    found so far: a host sees only its own unicast traffic. A check on the laptop's logs
    found 19 such addresses; 1,623 connection starts and 511 later pieces of this host
    had been without a direction.
  - `--this-host IP ...` names this host instead of inferring it. In a capture of two
    hosts (an attacker and a victim that never answers) both are in every flow, and the
    inference picks the attacker; the attack flows then read "out".
- Flow logs since rc37 record the direction and are not affected.
- Tests: 4 more (84).

**How much is really in a dataset**
- rc51: the number of rows says little when most rows are the same. The lab attack
  dataset of 11-12 has 155,083 rows, 99.9 % of them one-packet flows, and 43 different
  rows; a random split then tests rows the model has already seen.
  - `ml.train` prints and records how many different rows each class has (rows with the
    same feature values count once), and how many held-out rows are the same as a
    training row. What it trains on and how it splits is unchanged.
  - `ml.make_dataset` keeps, for every row, the input file it came from (`source`) and
    the time of its first packet (`first_ms`), so that a dataset can be split by capture
    or by time. `ml.eval --by-source` shows the rates per input file.
  - The records of rc49 carry both: `different_rows`, and the rows per `source` (the
    record inside the model file leaves the source names out, like the network names).
- Tests: 3 more (80).

**What the ML detector judges**
- rc50: two corrections.
  - A server's answer could be taken for a connection from outside. nfstream counts
    TCP flags per direction, and the rule of rc46 ("the source sent a SYN, and not all
    of its packets carried ACK") also fits a record that begins with a SYN-ACK and in
    which the server later sends an RST without ACK. Such a record was logged as a
    connection started by the server ("in") and classified. `flowpart.starts_here` now
    also looks at the other end: if it sent packets other than RSTs and no SYN, it is
    in a connection it started itself, and the record is a later piece ("cont", or
    "mid" when its start was not seen). In the flow logs of 11 days this was 1 of
    44,055 TCP records called a start. `ml.make_dataset` reads older logs the same way.
  - Connections this host started are not classified any more. They were scored, and
    a high score was written to the alert file and shown as "skip", although the
    source is this host, which is never acted on. `ml_detector.run` takes `own`
    (this host's addresses); the daemon passes `netinfo.Direction().own`.
- Known and not changed here: a TCP record without a SYN whose start was not seen is
  "mid" and is not classified (since rc46). That includes probes sent without a SYN
  (ACK, FIN, NULL and Xmas scans).
- Tests: 4 more (77).

**What a number rests on**
- rc49: training and evaluation leave a record. Until now `ml.train` wrote the model
  and nothing else, and `ml.eval` only printed: a result could not be traced to the
  data behind it afterwards.
  - `ml.train` writes `<model>.train.json`: every data file with its sha256, size and
    row counts (benign/attack, by network, direction and part), the split, the result
    on the held-out part, the versions of Python and the libraries, and the sha256 of
    the model file. The same record is stored inside the model file, there without
    directories and network names.
  - `ml.eval --record FILE` keeps a result the same way: the model and every data
    file with its sha256, the rows counted and left out, the table, the threshold
    found. Without `--record` it says that the result is not kept.
  - `ml.eval` reports a data file that the model was trained on (same sha256): its
    flows are not held out. Only whole files are compared; the same flows in another
    file are not noticed. A model trained before rc49 has no record, and `ml.eval`
    says so.
- `ml.eval` and `ml.fp_report` count the rates on the rows a live detector acts on:
  a connection starts in the row (`part` start) and this host did not start it. Before,
  they counted every row not marked "out", later pieces of connections included, which
  the detector has not judged since rc46. Rows without a `part` count as before.
  `ml.train` prints how many of its rows are of that kind; what it trains on is unchanged.
- Tests: 8 more (73); they need pandas, scikit-learn and joblib and are skipped without them.

**Older flow logs, read the new way**
- rc48: `ml.make_dataset` works out `part` and `dir` again for rows that have no `part`
  (flow logs written before rc46, and PCAPs), with the rules the live detector uses
  since rc46: it goes through the rows in time order with one `flowpart.Origins` for
  all inputs, so a connection is followed from one file into the next. A later piece
  of this host's own connection that the log marks "in" becomes "out"/"cont"; a TCP
  piece nobody saw start gets an empty `dir`. The logs are not changed; `--no-replay`
  keeps what they say. Each input reports how many rows were worked out and how many
  changed direction.
- Tests: 5 more (65); they need pandas and are skipped without it.

**A pause or practice mode undone by something else**
- rc47: three cases.
  - `practice end` resumed collection even when it had been paused before the practice
    began (`hyeongi pause`, then `practice start`): the earlier pause was gone and the
    capture unit ran again. It now resumes only a pause the practice made itself (the
    pause file says "practice: ..."). An earlier pause stays, and the result says so;
    `practice start` reports it and records it as `paused_before`. A practice started
    by an older version is handled the same way.
  - `hyeongi start` listed all four services as started even when hyeongi-capture had
    been skipped because collection is paused. It now lists the units that are active
    and names the others, with the cause when it is known.
  - The installers enabled and started their unit during practice mode, which turns
    start at boot off on purpose: `install-xdp.sh` would attach the XDP program,
    `install-snort.sh` would start Snort. Every installer now ends with
    `enable_and_restart` (packaging/lib/common.sh), which only installs the unit while
    practice mode is on; `install-snort.sh` and `use-suricata.sh` leave hyeongid alone
    then.
- Tests: 11 more (60).

**Who started the connection**
- rc46: a flow record now says which part of a connection it is, and `dir` in the flow
  logs comes from whoever started the connection. nfstream cuts a connection into
  several records (after 15 s without a packet, and every 120 s); each names as its
  source whoever sent the first packet of that record. So the later pieces of a
  download this host started were logged as flows "in" from the server, and classified
  as such. Found by counting a laptop's logs: of 1,967 inbound TCP rows, 1,962 had no
  SYN, and all 1,967 went to an ephemeral port of this host, where nothing listens.
  - `hyeongi.flowpart.Origins` remembers who started each connection (TCP: the side
    that sent a SYN without ACK; other protocols: the first record) for an hour (TCP)
    or five minutes, at most 50,000 connections.
  - The flow logs gain `part`: "start", "cont" (a later piece; the starter is
    remembered) or "mid" (a TCP piece of a connection nobody saw start: `dir` is empty).
  - The ML detector classifies only "start" records. Later pieces and "mid" records
    are logged, not judged: the source of such a record is not who started it.
  - `ml.make_dataset` keeps `part` and has `--part`. Logs written before rc46 are not
    changed: their `dir` is wrong for later pieces, and their `part` is empty.
  - The model in use was trained on those logs. Its benign "inbound" examples were
    pieces of this host's own connections, so it should be trained again on logs
    written since rc46; until then its scores for real inbound connections are untested.
- rc46: flow logs are deleted for the disk they take, not for how many there are. A new
  file starts with every daemon start, so a daemon restarted often reached the limit of
  100 files with 1,800 rows a file and began deleting the oldest. Now the oldest files
  go only when all of them together take more than `capture.keep` full files would
  (`keep` x `rows_per_file` x 400 bytes; 2 GB with the defaults).
- Tests: 14 more (49), for the rules above and the disk limit.

**Tests**
- rc45: the first automated tests (`tests/`, run with `python3 -m pytest -q tests`): 35
  cases for the rc43 fixes - the XDP attachment check, the retry after a failed block,
  `hyeongi net`, `practice end` and `demo on`. They need no root, network or bpftool;
  every outside command is replaced by a fake. Whether packets are really dropped is
  still checked by hand (docs/testing.md).

**Screenshots**
- rc44: the README shows the terminal menu and the desktop app under the new name
  (`docs/figures/terminal-menu.png`, new `docs/figures/app-status.png`). One Korean
  particle after the name in the README is fixed.

**Reported blocks are real blocks**
- rc43: fixes for cases where HYEONGI said more than it did.
  - XDP: the pinned program and maps outlive the attachment (an interface that is removed
    and created again loses it), and `xdp load` answered "already loaded" without looking.
    A map update then succeeded and was logged as `[BLOCK]` while nothing was dropped.
    Now `load` attaches again when the attachment is missing. Every block first checks,
    by program id, that the program is on the interface it was loaded for (`bpftool net
    show`, at most every 30 s) and attaches it again if not; if that fails, the block is
    logged as `[would-block] (block failed: ...)`. hyeongid repeats the check every
    `expiry_interval` for the entries already in the map and logs when blocked IPs are
    not being dropped. `hyeongi xdp` has a `loaded for` line, and `practice end` checks
    the attachment, not only the pins. When bpftool's answer cannot be read, nothing
    changes compared with before. `/run/hyeongi-xdp.iface` now holds "iface mode".
  - The interfaces are still the ones in the config. `hyeongi net` names the watched one
    and warns when the default route is on another (traffic there is not inspected);
    hyeongid warns at start when `ml.iface` and `xdp.iface` differ. Following the default
    route is not in this version.
  - A block that failed was remembered as handled for the whole `block_timeout`, so that
    source was not tried again for an hour. It is tried again after 60 s (IDS bridge and
    ML detector).
  - `hyeongi net` showed "ENFORCE (trusted)" on a trusted network even with
    `enforce: false`. It shows what really happens: ENFORCE, or OBSERVE-ONLY with the
    reason.
  - `hyeongi pause` did not survive a reboot for the packet capture: the unit was stopped
    but still enabled, and benign-*.pcap files were written during a pause on the test
    laptop. The capture unit now has an ExecCondition on the pause flag and does not
    start while it exists. Installed units: run `install-capture.sh` again.
  - `practice end` left hyeongi-capture stopped when everything had been stopped before
    `practice start`. It runs again if it ran before or starts at boot.
  - `demo on` refuses during practice mode (hyeongid only waits then, so Snort would run
    with nothing reading its alerts).
  - The menu said "Enforcement is never automatic", which is not what `enforce: true`
    does. It says: blocking is off until `enforce: true`; once on, detectors block
    without asking.
  - Docs: the repository is `VertigoJang/HYEONGI`.
  - Tested with fake commands and made-up bpftool answers (single and multi-attachment
    form) only; not yet run on a machine with the program attached.

**Name**
- rc42: the project is called HYEONGI: Host-based, Your-network-gated Enforcement with
  On-device Network Guard & Inspection.
  - Every name follows it: the launcher `hyeongi`, the daemon `hyeongid`, the Python
    package, the units `hyeongi-ids`, `hyeongi-xdp` and `hyeongi-capture`, the nftables
    tables `ip hyeongi` and `ip6 hyeongi`, the XDP pin directory and its maps, the paths
    `/etc/hyeongi`, `/var/lib/hyeongi`, `/var/log/hyeongi` and `/usr/local/lib/hyeongi`,
    the `HYEONGI_*` environment variables, the Windows folder, tasks and firewall group,
    and the lab names of `lab-netns.sh` (`hy-host`, `hy-atk`, `hyatk`, `hylab`).
  - An install made under the earlier name is not migrated: uninstall it with that
    version's scripts and install again. Keep `net-salt` next to the flow logs when
    moving data, or every `gw-` network tag changes.
  - New logo (the shield with an H) and banner. Nothing else changes in behaviour.

**Inspection: the LLM review now does what the name says**
- rc41: the app and `hyeongi stats` show whether the services run now, not what the
  last status file said.
  - Found on the test laptop: after "전체 중단" (or `hyeongi stop`) the app kept showing
    every service as running, and the power button stayed "전체 중단", so the app could
    stop HYEONGI but not start it again. hyeongid writes status.json itself; once it
    stops, the file keeps its last "active" states.
  - Linux: the app and `hyeongi stats` ask systemd directly (`systemctl is-active`, no
    root needed). Windows: the file is used while it is fresh; once it is older than a
    minute the states are shown as unknown instead of repeated.
  - While hyeongid is stopped the app says so ("전체 중단됨") and marks the numbers as
    the last values from before the stop.
- rc40: practice mode survives reboots, and DNS-spoof alerts no longer block on their own.
  - Found during the first real use: the laptop rebooted twice during a 6-hour exercise
    and the services, enabled at boot, came back (13:11-15:43 and 16:03-16:04): detection
    and XDP ran for 2.5 hours although practice mode meant "everything off". Training
    data stayed clean only because the pause flag is a file.
  - `practice start` now also turns start-at-boot off for the units that had it (and
    remembers which); `practice end` turns it back on, restarts hyeongi-xdp (oneshot:
    attach again) and checks that start-at-boot was restored. hyeongid started by
    hand during practice mode waits until it ends; `hyeongi start` refuses.
  - `1:254` (PROTOCOL-DNS SPOOF, TTL of 1 min) joins the default `ids.review_rules`:
    logged and reviewed, never a block on its own. The source of a spoofed DNS answer
    is the resolver it imitates, so blocking it cuts off DNS rather than the attacker;
    the one IDS would-block of the first day of the live model was 8.8.8.8 for this rule.
    Installed configs keep their own list: add "1:254" there.
  - `ml.make_dataset --rename-net OLD=NEW` reads a network tag under another name (rows
    logged before the network was named); the logs are not changed.
- rc39: practice mode, for attack practice from this host (the procedure first done by hand
  for a Metasploitable2 web-attack exercise).
  - `sudo hyeongi practice start [--target IP ...] [memo]`: remembers whether
    hyeongi-capture was running, pauses collection (window in pauses.log), stops
    hyeongid, hyeongi-ids, hyeongi-xdp (program detached) and hyeongi-capture,
    checks that they and the XDP pins are gone, and records the time and the newest
    flow log.
  - `sudo hyeongi practice end`: starts the services again, resumes collection,
    leaves hyeongi-capture as it was, and checks: services up, XDP attached
    (backend xdp), the newest flow log from before unchanged, no flow log written
    during the practice, no flow row with a target address. Result in practice.log;
    exit code 1 when a check fails.
  - `sudo hyeongi practice scrub IP` removes rows with that address from the flow
    logs (not the one hyeongid is writing).
  - The app has a "실습 모드 시작 / 종료" button next to "전체 중단": it asks for a memo
    and optional target IPs, shows the check results at the end, and while practice
    mode is on it says so (instead of "hyeongid may have stopped") and disables the
    power button. The practice state is read from its own file, so the app shows it
    even when the status file is stale or missing.
- rc38: the last two would-block entries in the test laptop's whole history are explained
  and fixed, and the evaluation tools judge only flows a detector acts on.
  - `1:451` (PROTOCOL-ICMP Timestamp Reply) joins the default `ids.ignore_rules`, next to
    1:408 (Echo Reply). Both would-blocks (11-16 23:39, 11-17 11:24) were this host's own
    server answering the ICMP timestamp probe that nmap sends during host discovery,
    while this host scanned that server. A timestamp *request* arriving (recon of this
    host) still counts. Installed configs keep their own list: add "1:451" there.
  - `ml.eval`: with a `dir` column, the FPR table and the threshold recommendation use
    only flows not started by this host, and it says how many outbound benign flows it
    left out; `--by-dir` still shows all directions. Before, this host's own scans in
    the benign set made it report that no threshold could reach 1 %.
  - `ml.fp_report`: the headline adds the false-positive rate on flows a detector could
    act on, with a rule-of-three bound when it is 0; the flow-size comparison and the
    "small flow = attack" verdict use those flows, and outbound false positives are
    listed apart. When every false positive was started by this host it says so
    instead of diagnosing a bias.
- rc37: flow direction. The flow logs gain `dir`: "in" when another host started the
  flow, "out" when this host did (netinfo.Direction, from this host's own addresses).
  Found while tracing the 9.74% false-positive rate of the model-v3 experiment: 3,983 of
  its 3,985 false positives were this host's own nmap scans (top 1,000 ports, four
  runs) of its own server, labelled benign because the whole flow log was taken as
  benign. An unanswered outbound SYN is feature-identical to a scan probe against a
  silent host, so the model flagged it, and a model trained on such rows as benign
  misses those probes. The live detectors never act on flows this host started (the
  source is a local address), so those rows were neither real false positives nor
  useful benign examples.
  - `ml.make_dataset --dir in|out` keeps one direction; older logs and PCAPs get the
    direction inferred per file (this host's addresses are the ones present in most
    flows, found greedily: one IPv4 address per network plus IPv6 addresses), and the
    addresses it settled on are printed. Output counts flows per direction.
  - `ml.eval --by-dir` and `ml.fp_report` (part 1c) split false positives into inbound
    (could lead to a block) and outbound (never blocked).
  - Training and evaluation data for the detector should be inbound benign flows plus
    attacks: `--label 0 --dir in`. Evaluate by time (older log files for training,
    newer for evaluation); a random split of flows put 42.5 % of evaluation rows
    verbatim into training on the test laptop.
- rc36: fit to the machine, and see where false positives come from.
  - `hyeongi tune` shows RAM, CPU threads, the GPU share of the last review and the
    free disk, and the LLM model / fallback / num_ctx / timeout and flow-log size that
    fit them; `sudo hyeongi tune --apply` writes them (comments kept) and restarts.
    Tiers by RAM (Ollama on an integrated GPU shares system memory): >= 14 GB
    qwen2.5:7b + 3b, >= 7 GB qwen2.5:3b + 1.5b, below that qwen2.5:1.5b with num_ctx
    2048; one tier lower and a 600 s timeout when the last review ran mostly on the
    CPU. Flow logs get 10 % of the free disk, 0.5–4 GB. Missing models are named with
    the `ollama pull` command. The same keys may be set to `auto` and are then resolved
    each time the config is loaded.
  - `python3 -m ml.fp_report --model M --data held-out.csv [--data attack.csv]`: false
    positives at the operating threshold by service (protocol/port) and by network,
    flow size (packets, bytes, duration) of true negatives vs false positives vs true
    positives, the share of flows with <= 3 packets in each, and the features the
    forest relies on. It says so when false positives are small flows like the attacks
    and unlike other benign flows (the "small flow = attack" bias seen in the v3
    experiments).
  - `ml.make_dataset` keeps `dst_port` and `protocol` for that report.
- rc35: two problems found by attacking HYEONGI from the netns lab (IPv4 and IPv6).
  - Fixed (from rc33): an IPv6 attacker on the same /64 as this host was never flagged.
    rc33 counted every address in this host's on-link IPv6 networks as local, to cover
    temporary addresses; in the lab (fd99:199::/64 on both ends) Snort raised 6 alerts
    for fd99:199::2 and the bridge skipped them all, while 10.199.0.2 was flagged. Now
    an address in an on-link /64 that is not in the cached set triggers an immediate
    re-read of this host's addresses (at most every 2 s): a new temporary address of
    this host is still local, a neighbour is not. Neighbours are treated like RFC1918
    neighbours: not blocked by default, blocked with `block_private` (demo mode).
    `hyeongi ctl block` may block such a neighbour (a person's decision).
  - The LLM review answered a Korean report with Chinese reasons (qwen2.5:7b). The
    prompt now states the language in that language as well, and an answer that still
    contains Chinese characters is asked again once; the report says when that
    happened, or that the reasons are still partly Chinese.
- rc34: every logged flow says which network it came from. The flow logs gain a `net`
  column, so training data from home, a campus Wi-Fi or a cafe can be told apart,
  filtered and evaluated separately (FPR found in the v3 experiments may come from one
  network rather than the model everywhere).
  - The tag is the name given with `sudo hyeongi name-here <name>` (e.g. home,
    school), stored per default-gateway MAC in `networks.names`; `unname-here` drops
    it. An unnamed network gets `gw-` + 8 hex of a salted hash of the gateway MAC;
    no gateway (offline) or no MAC (Windows) gives `unknown`. The salt is random per
    host (`/var/lib/hyeongi/net-salt`) and never written to the flow logs: a bare
    hash of a MAC is reversible in seconds (the first half is a vendor prefix), a
    salted one is not, so a shared CSV says "same network as that row", not which.
  - The tag is re-read every 30 s and set when a flow ends; hyeongid logs each
    change ("flow logging: network tag ..."). `hyeongi net` shows the tag here.
  - `ml.make_dataset` keeps the column and adds `--net` / `--exclude-net` (keep or
    drop networks) and `--set-net` (tag rows that have none: PCAPs, logs before
    rc34, which become `unknown` otherwise); it prints the flow count per network.
  - `ml.eval --by-net [--threshold 0.90]` adds FPR and TPR per network.
  - Editing `networks:` (trust-here, name-here) now rewrites both keys together;
    before, trust-here wrote only `trusted_gateways`.
  - Earlier flow logs cannot be tagged after the fact: they mix networks and carry
    no gateway information.
- rc33: IPv6 sources are blocked. Before, every detector skipped IPv6 sources on
  purpose (the blocklist was IPv4-only), so an attacker reaching this host over IPv6 was
  detected but never blocked.
  - XDP: a second pinned map `hyeongi_block6` (16-byte source address, same expiry
    value) next to `hyeongi_block`; the program checks IPv6 packets against it.
    Loaded and run through the kernel verifier and `BPF_PROG_TEST_RUN` on 6.18:
    listed v6 source dropped, other v6 passed, expired entry passed and deleted,
    truncated v6 header passed, IPv4 unchanged. A program attached before rc33 has no
    IPv6 map: `hyeongi xdp` says so, IPv6 blocks fail with a log line instead of
    stopping the detector, and `sudo systemctl restart hyeongi-xdp` attaches the
    new one (`hyeongi.xdp load` over an old program reloads it and keeps the IPv4
    entries).
  - nftables: a second isolated table `ip6 hyeongi` (same set/chain/priority -150).
    Detectors create it when it is missing, without touching the IPv4 table, so an
    upgrade keeps active IPv4 blocks. `ips()` reads both sets through `nft -j`.
  - Windows firewall rules accept IPv6 addresses too (not yet tested on Windows).
  - Never blocked, as with IPv4: loopback, link-local (fe80::/10), multicast,
    unspecified, IPv4-mapped (::ffff:0:0/96), site-local; unique-local fc00::/7 is
    treated like RFC1918 (blocked only with `block_private`).
  - Local infrastructure (`protect_local`) now includes this host's IPv6 addresses
    and IPv6 DNS servers, and any address inside this host's on-link IPv6 networks
    (/64): IPv6 hosts make new temporary addresses on their own (RFC 8981), so an
    exact-address list would lag behind by up to a minute. Other hosts in the same
    /64 are therefore not blocked either, as RFC1918 neighbours are not by default.
  - Addresses are compared in canonical form (Snort, Suricata, nfstream, `skip:`
    and `hyeongi ctl block` may spell the same IPv6 address differently).
  - `hyeongi ctl block/unblock/skip-add` accept IPv6. The LLM review is told the
    on-link IPv6 networks.
  - Limit: an IPv6 entry is one address (/128). An attacker that rotates addresses
    inside its own /64 needs one entry per address; prefix blocking is not done yet.
  - `lab-netns.sh up` also gives the lab IPv6 addresses (fd99:199::1 host side,
    ::2 attacker) when the host has IPv6, and `mode drop|reject` now applies to
    both families (table `inet hylab`, `reject with icmpx`; same ICMP answer for
    IPv4 as before). The self-test adds and removes 2001:db8::250 as well.
- rc32: `lab-netns.sh mode rst|drop|reject` sets how the victim (hy-host) answers an
  attack, in an isolated nft table `ip hylab` that only matches traffic arriving on
  hy-host. rst = host default (closed TCP->RST, closed UDP->ICMP unreachable, like Kali);
  drop = silent (firewalld/Windows); reject = ICMP admin-prohibited (a REJECT firewall).
  Snort sniffs the link before netfilter, so it still sees every attack packet — only the
  answer changes. This is the environment switch for collecting ML training data across
  response modes (model v3), all inside the isolated netns, independent of the real
  network. `down` and `mode rst` clear the table; `status` shows the current mode.
- rc31: `hyeongi net` (read-only) no longer needs root; only the commands that
  change state (trust-here, untrust-here, block, enforce, ...) still do.
- rc30: per-network enforcement. HYEONGI now decides whether to actually block
  by the current network's default-gateway MAC. `hyeongi ctl trust-here` adds the
  network you are on (home) to `networks.trusted_gateways`; from then on every other
  network (school, cafe) is observe-only -- detection and the report run as usual, but
  nothing is added to the kernel blocklist, so an unfamiliar network's quirks or a
  stray practice packet can never cause a block you did not intend. Re-read every 30 s,
  so moving between networks switches mode on its own. Opt-in: an empty trusted list
  leaves blocking to `enforce:` everywhere (unchanged). Gated in both the IDS and ML
  block paths. `hyeongi net` shows the current network and whether it enforces;
  `hyeongi services` shows it too; `hyeongi ctl untrust-here` removes a network.
- rc29: a master on/off switch for the whole stack. `hyeongi start` / `hyeongi stop`
  (root) start or stop every service at once (hyeongid, ids, xdp, capture); the desktop
  app gets a "전체 가동 / 전체 중단" button next to the service list. Stopping halts
  detection and new blocks but leaves the kernel blocklist as it is — IPs already blocked
  stay blocked until block_timeout or `hyeongi flush` (option 1). `hyeongi ctl start|stop`
  is the privileged path the app calls through pkexec.
- rc28: the LLM verdict table marks IPs whose only block-capable alerts are review-only
  rules (UDP port scans, payload rules on plain ports) as "(차단 안 됨) / (not blocked)".
  The model can still call such an IP an attack -- in the eval all models wrongly called a
  P2P peer (one UDP port-scan alert + many ICMP-unreachable, i.e. this host's own outbound
  UDP) an attack -- but the rule layer does not block it, and now the person reading the
  report sees that, so a wrong LLM verdict cannot mislead them into unblocking a real one.
  The rc27 prompt wording that tried to teach the model this case is reverted: it had no
  effect (both 3b and 7b still called the peer an attack), confirming the fix belongs in the
  rule layer, not the prompt. The default review model stays qwen2.5:7b.
- rc27: the review falls back to a lighter model. If the main model (`triage.model`,
  default qwen2.5:7b) fails or runs mostly on the CPU (GPU share < 0.5 from /api/ps),
  the request is retried once on `triage.fallback_model` (default qwen2.5:3b); the
  report and log name the model that answered and why it fell back. On a 16 GB laptop
  the eval (triage_eval) ranked qwen2.5:7b clearly above 3b/1.5b: 7b caught every
  attack and never called one a false positive, while the small models called obvious
  lab attacks (SYN flood + port scan + ML p=1.00) false positives. So the default stays
  7b, with 3b only as a degraded fallback. The prompt now says a UDP port-scan alert
  paired with many ICMP-unreachable (1:402) from one source is this host's own outbound
  UDP, not a scan of it (all three models had wrongly called such a peer an attack).
  Every LLM section carries a one-line caveat: advisory only, blocking is decided by the
  rules and ML, and an LLM can invent its reasons.
- rc26: `python3 -m hyeongi.triage_eval --models a,b,c --repeat 3` scores models on
  the review with 10 cases whose answer is known (4 attacks from the lab and an
  internet scan, 6 false positives seen on the laptop: CDN payload matches, a package
  mirror, a QUIC server, a P2P peer, an HTTP 403, a DNS server), three prompts of four
  IPs built by the real prompt code. It reports correct verdicts, attacks caught,
  attacks called false positive, "unclear", invalid JSON, verdicts that change between
  runs, and time. Read-only; meant to pick the model per hardware class.
- rc25: the review is tuned for a GPU Ollama shared with another project on the laptop
  (one model loaded at a time, OLLAMA_MAX_LOADED_MODELS=1). Each request sends
  `keep_alive` (default 5m) and `num_ctx` (4096); the timeout is 300 s instead of 180
  (a request can queue behind another client's, then cold-load: one measured run took
  190 s); a refused connection or 5xx is retried once after 10 s. The report and the
  log record where and how fast the review ran: GPU share from `/api/ps`, load/prompt/
  generate seconds, tokens against the context, with a warning when part ran on the CPU
  or the prompt filled the context. New `triage:` keys `timeout`, `num_ctx`,
  `keep_alive`, `retries`; the default host is 127.0.0.1. `hyeongid.service` no longer
  orders after the system `ollama.service` (Ollama now runs as a user service).
- Reviews the IPs that were blocked, or with `enforce: false` would have been
  blocked; before, dry-run left nothing to review.
- Compares flagged IPs with this host's DNS servers, default gateway and own
  addresses (Linux and Windows) and marks those as false positives without
  waiting for the model.
- Gives the model each flagged IP with its top signatures plus the local
  network context, and asks for false positives and likely real attacks.
- rc17: the evidence per IP no longer depends on the newest-N window. For
  each flagged IP the review counts everything of the last
  `triage.summary_minutes` (default 60): all alerts, distinct destination
  ports, ML flows with the highest probability, first and last time seen.
  Key detections (port scan, SYN flood, SSH brute force, ML) are always
  listed; before, only the top three signatures were, and a single port-scan
  alert could be cut. Times from another day carry the date, and if an
  alert file is too large to read back to the start of the span, the prompt
  says from when the counts are complete instead of passing them off as whole.
- rc17: alerts the config ignores (decoder and protocol-anomaly gids, noisy
  rules) no longer use up the newest-N window; the prompt says how many were
  left out. The window is also limited to the same time span, so an old
  flood no longer shows up as recent.
- rc17: right after an attack the review waits until detectors stop
  reporting (`triage.settle`, default 20 s, at most 90 s). The ML detector
  judges a connection only after it ended, so a review started at once saw
  only part of its verdicts.
- rc18: the review also reads the rotated generations of an alert file
  (Snort renames a full alert_json to `<name>.<time>`), so a span that
  crosses a rotation is counted whole.

**IDS capture length**
- rc24: `1:1201` (a web server answering HTTP 403 Forbidden) joins `review_rules`. It
  made two CDN servers (Fastly and another) would-block IPs on the laptop: a refused
  request of this host, not an attack on it. Checked on Kali after rc20: Snort runs with
  `-s 65535`, and since that restart 116:6 / 116:275 / 137:2 are 0 while other rules
  (1:254, 129:15, port_scan, the lab rules) keep alerting.
- rc23: Snort UDP port-scan alerts (122:17, 18, 20, 21, 22, 24) are review-only
  (`ids.review_rules`), like payload rules on plain ports. Replaying a week of laptop
  alerts, all ten external would-block IPs were UDP port scans: nine were peers in
  ISP networks whose alerts were otherwise ICMP port unreachable (1:402), i.e. answers
  to this host's own UDP; one was a server on UDP 443 (QUIC). TCP port scans still block.
  The triage prompt explains both cases.
- rc22: payload signatures (`INDICATOR-SHELLCODE*`, `SHELLCODE*`) on plain ports are
  review-only: logged as `[review]`, counted on the status board and shown to the
  triage, but they never block by themselves. On the laptop all six would-block IPs of
  one day other than the lab attacker came from such rules on CDN and package servers
  (CloudFront, Fastly, Cloudflare, Google, Canonical port 80 during a container build).
  Other alerts from the same IP still block as before. The triage prompt marks such IPs
  "[review only]" and explains why plain-HTTP downloads match these rules.
  `ids.payload_block: true` restores the old behaviour.
- rc21: fewer false alarms that cannot be acted on.
  `1:396` and `1:449` (ICMP unreachable / TTL exceeded replies) join the default
  `ignore_rules`. Payload rules (`INDICATOR-SHELLCODE*`, `SHELLCODE*`) are ignored only
  when either port is a TLS port (`encrypted_ports`): there the matched bytes are
  ciphertext from a CDN, not shellcode. The same rule on port 80 still counts.
  Alerts are parsed with `sport` as well as `dport`. Alerts whose source is this host
  are dropped (as before, through the local-address set); devices that reach you on
  purpose, such as a tablet using VNC, belong in `skip`. The netns guide now says
  `nmap -n`.
- rc20: Snort runs with `-s 65535`. With GRO on (the default for most NICs and
  wifi drivers), the kernel hands Snort merged packets far larger than its
  default 1518-byte snaplen. Snort cut them and raised 116:6 "IPv4 datagram
  length > captured length" (70 % of all alerts on the laptop) and 137:2 TLS
  anomalies, and the cut-off payload was never inspected. Side by side on the
  same traffic for 3 minutes: 116:6 63 -> 0, 137:2 26 -> 0, while unrelated
  signatures matched (129:15 8/10, 1:254 8/8). Re-run `install-snort.sh` to
  regenerate the service.

**Lab**
- rc20: `packaging/lab-netns.sh up|down|status` builds an attacker without a VM:
  network namespace `hyatk` (10.199.0.2) joined to the host by a veth pair
  (`hy-host`, 10.199.0.1), no route anywhere else. `hyeongi demo on hy-host`
  watches it. veth supports native XDP, so generic and native can be compared
  on one machine.

**Status**
- rc19: manual blocks (app button or `hyeongi ctl block`) are counted. They
  are logged to `/var/lib/hyeongi/manual-blocks.log`; `hyeongi stats` and
  the app show today's blocks as automatic + manual. Before, a manual block
  left "blocked today: 0".
- rc19: the reason shown for a flagged IP is its strongest detection with
  counts (SYN flood, then port scan, SSH brute force, ML, then the most
  frequent), built from every alert of that IP, e.g.
  `HYEONGI possible SYN flood x3 · (port_scan) TCP filtered portscan x1 (+2종)`.
  Before, it was whichever alert happened to trigger the flag (often a telnet
  probe from the start of a port scan).
- rc19: `hyeongi stats` shows "차단 중" for a flagged IP that is in the
  kernel blocklist, as the app already did.

**Alert floods**
- rc18: `install-snort.sh` adds a Snort `event_filter` that reports the SYN
  flood (1100010) and SSH brute-force (1100011) rules at most once a minute
  per source. `detection_filter` alone fires on every packet past the
  threshold: one lab flood wrote about 290,000 alerts (190 MB). Detection,
  blocking and re-blocking after `block_timeout` need only one alert. If
  `snort -T` rejects the filter, the script falls back without it.
- rc18: hyeongid deletes rotated alert files beyond `ids.keep_rotated`
  (default 3, i.e. about 300 MB of Snort alerts) and keeps one rotated ML
  alert file.
- rc18 fix: re-running `install-snort.sh` rewrote every `alert_file:` line in
  the config, including `ml.alert_file`; it now changes only the `ids:` and
  `triage:` sections.
- The model now sees the evidence per IP: how many distinct destination
  ports it reached, how many ML flows it triggered and the highest ML
  probability. ML detections are counted as one signature instead of one per
  port, and the prompt names this host's own addresses (rc16: a clear port
  scan plus SYN flood from the lab VM had come back as "unclear").
- The report ends with a ready-to-paste `skip:` line. Still read-only: the
  blocklist and the config are only changed by a person.
- If Ollama is unreachable the report is still written (local part only) and
  the run exits non-zero.
- Reports in Korean when `triage.lang: Korean`.
- The model answers in JSON (one verdict per reviewed IP: false positive,
  attack or unclear, with confidence and reason). Verdicts about IPs that were
  not under review are dropped, so the report never states things about the
  gateway, the skip list or made-up addresses. The host's own DNS servers and
  gateway are decided without the model and are not sent for review.
- The skip suggestion comes in two lines: certain (local infrastructure) and
  with the IPs the model called false positives with high confidence.

**Detection**
- `ids.ignore_gids` (default 116 decoder, 119 http_inspect, 128 ssh,
  129 stream_tcp, 137 ssl) and `ids.ignore_rules` ("gid:sid"): alerts that
  never lead to a block. The triage still sees them. Alerts now carry their
  gid. On the RHEL test machine these inspectors produced most alerts and, with
  ssl alone, 505 distinct "attacker" IPs from ordinary HTTPS traffic.
- `protect_local` (default on): never block this host's current DNS servers,
  default gateway and own addresses; re-read every minute so it follows a
  laptop between networks. On the test machine the DNS-spoof rule 1:254 fired
  on four different resolvers over two networks, which a static skip list
  cannot keep up with.
- Default `ids.ignore_rules`: 1:402 (ICMP port unreachable) and 1:408 (ICMP
  echo reply), replies to this host's own traffic.
- A source that keeps alerting is blocked again once its block expired. Before,
  each source was acted on only once per daemon run.

**Testing**
- `packaging/selftest.sh` and `packaging/windows/selftest.ps1`: end-to-end
  checks (config, services, enforcement round trip with 203.0.113.250,
  alert parsing, capture, local network, Ollama). `docs/testing.md`.
- `hyeongi.diag`: read-only probes used by the self-tests.

**Capture**
- Fixed: every restart of `hyeongi-capture` (each boot) started the ring
  buffer again at `benign.pcap00`, overwriting what earlier boots captured, so
  the benign data set never grew past one session. Files are now named
  `benign-<start time>.pcapNN`; old files are removed only to stay near the size
  cap (default 4 GB, `HYEONGI_CAPTURE_GB`). Reinstall with
  `install-capture.sh` to switch.
- Flow logging now also runs on Linux (`capture.enabled: auto`, on when
  nfstream is installed): one CSV row of features per finished flow. Raw
  headers on the test machine grew by about 1 GB per hour of heavy use, so the
  packet ring only ever held the last hour or so; flow rows are what builds a
  multi-week benign set. `capture.rows_per_file` and `capture.keep` bound the
  disk use (default ~2 GB). The self-test reports how many flows are logged.
- The flow CSV header is written at once and rows reach the disk at least
  every 30 s.

**Shutdown**
- Fixed: stopping or restarting hyeongid took 90 s and ended in SIGKILL once
  flow logging was on, because nfstream's capture worker processes ignore
  SIGTERM and Python waited for them at exit. The daemon now flushes the flow
  CSV, kills its own worker processes and exits at once; the unit also sets
  `TimeoutStopSec=15`.

**ML detector**
- Fixed: the ML detector ignored `skip:` and `protect_local`, and never acted
  on a source again after its block expired. It now follows the same rules as
  the IDS bridge.
- ML detections are written to `ml.alert_file` in the Snort JSON format with
  gid 9000, so the LLM triage reviews them with the IDS alerts, and they show
  in the app and `hyeongi stats`.

**Human-in-the-loop blocking**
- `hyeongi ctl block <ip>` and a "선택한 IP 차단" button in the app: a person
  blocks an IP for `block_timeout` after reading the LLM review, also with
  `enforce: false`. Refuses this host's DNS servers, gateway, own addresses,
  skip-listed and loopback IPs.
- The app shows IPs currently in the kernel list as "차단 중" and the XDP
  dropped-packet counter.

**Demo mode**
- `hyeongi demo on <iface>` / `off`: move IDS, ML and XDP to an isolated lab
  interface (e.g. a VirtualBox host-only network), with enforce off,
  block_private on and training-data collection paused; `off` restores the
  saved config and Snort unit.
- `hyeongi demo on <iface> --model FILE`: use an ML model only while in
  demo mode; `off` removes it again or restores the model that was there.
- `ml.eval` no longer prints the old `hyeongi detect` command, warns when
  the held-out benign set is too small to support a 0% false-positive claim,
  and says so when no held-out attacks were given.
- Fixed: `hyeongi-xdp` stop detached from the interface named in the config
  instead of the one it was attached to, so switching interfaces left the old
  attachment behind.
- local.rules: SYN flood and SSH brute-force rules (detection_filter).
- Default `ids.ignore_rules` extended with what the test laptop raised on
  ordinary use and on plain pings: 1:399 (ICMP host unreachable), the
  informational PING rules 1:366/1:384/1:480/1:29456, and the port_scan sweep
  alerts 122:3/7/19/23. Port scans against this host still block.
- SYN-flood rule threshold raised to 1500 SYN in 2 s: at 200 a plain
  `nmap -sS` scan already triggered it.

**Desktop app**
- `hyeongi gui` (PySide6, Linux and Windows): status, alerts, blocked and
  would-be-blocked IPs with unblock and add-to-skip, the LLM report with a
  run-now button, enforce on/off and collection pause/resume. Runs as the
  user; changes go through `hyeongi ctl` with pkexec (Linux) or UAC (Windows).
- hyeongid writes `status.json` (world-readable) every 5 s: today's alert,
  block and would-block counts, recent alerts with the action taken, flow
  count, services, blocklist.
- `hyeongi stats`: the same summary in the terminal.
- Today's counts, flagged IPs and recent alerts survive daemon restarts.

**Triage schedule**
- Fixed: the hourly LLM review only ran after a full hour of uninterrupted
  uptime, and its timer stopped while a laptop was suspended, so on the test
  machine the report was a day old. It is now scheduled by the report's age
  (checked every minute, first run 2 minutes after start), retrying after
  10 minutes if a run produced no report.
- Menu entries: "HYEONGI" opens the app, "HYEONGI (terminal)" the banner
  launcher. Windows installs PySide6 and both Start-menu shortcuts.

**Collection control**
- `hyeongi pause [reason]` / `hyeongi resume` (Linux and Windows): stop
  saving training data during attack practice on the same host while detection
  keeps running. Pauses are logged to `pauses.log`.

**Other**
- The terminal banner (Linux and Windows) shows only the logo, the name and
  the version; the taglines are gone.
- `install-capture.sh` picks the default-route interface when none is given.
- The example config uses `eth0` instead of a machine-specific interface.

## 2.0.0

First public release of HYEONGI.

**Daemon**
- `hyeongid`: one daemon with supervised workers: IDS alert bridge, ML flow
  detection with flow logging, block expiry, and hourly local-LLM triage.
- Enforcement is off by default (`enforce: false`, log only). Private,
  loopback, link-local and multicast addresses are never blocked unless
  `block_private: true`. Every block expires after `block_timeout`.
- The triage (Ollama) is read-only: it reads alerts and the block list and
  writes a report.

**Detection**
- Reads Snort 3 `alert_json` and Suricata `eve.json` (auto-detected per line),
  following rotation and truncation.
- `hyeongi-ids`: a Snort 3 sensor managed by HYEONGI (generated config,
  `port_scan`, local rules, optional community rules; validated with `-T`).
- ML detector: nfstream statistical features and a RandomForest classifier;
  `ml.make_dataset`, `ml.train` and `ml.eval` (false-positive rate and
  threshold choice).
- `hyeongi-capture`: boot-time benign-traffic capture (headers only, ring
  buffer), with SELinux and AppArmor handling.

**Enforcement**
- nftables: isolated table `ip hyeongi`, input hook at priority -150, set
  with timeouts.
- XDP: `hyeongi_xdp.c` with pinned maps in `/sys/fs/bpf/hyeongi`; expiry
  is checked in the kernel. `hyeongi-xdp` re-attaches it at boot.
- Windows: Windows Defender Firewall rules in group `HYEONGI`, expiry
  reconciled by the daemon.

**Platforms**
- Linux: RHEL/Rocky/Fedora, Debian/Ubuntu, Arch, openSUSE. Installers detect
  the distro and print the right package names. Tested on RHEL 10.2.
- Windows 10/11: `install.ps1`, scheduled tasks `hyeongid` and
  `hyeongi-suricata`, Npcap capture. Not yet tested on real hardware.

**Tools**
- `hyeongi` launcher with banner and menu (`services`, `logs`, `report`,
  `xdp`), desktop entry and icon.
- `benchmark/`: enforcement-layer benchmarks (nftables vs XDP).
