"""Suricata's own events and ET Open's informational rules do not block.

The rule so far: an alert that is not on a list blocks. The lists were filled
for Snort; for Suricata they held one rule. One week of the test laptop
(2026-12-10 to 12-16, 12,316 alerts): eight rules could block, 32 sources.
Six were Suricata's own events (30 sources): a packet with an odd timestamp,
retransmissions, a server repeating headers, a QUIC packet it could not read.
Two were ET INFO / ET HUNTING (one source each). None was an attack on this
host. Rules that are attack signatures still block."""
import json

import pytest

from hyeongi import alerts, config, snort_bridge
from hyeongi.alerts import Ignore, parse_alert


def eve(sid, sig, src="203.0.113.9", gid=1, when="2026-12-16T01:35:00.000000+0900"):
    return json.dumps({"timestamp": when, "event_type": "alert",
                       "src_ip": src, "src_port": 443, "dest_ip": "192.168.35.166",
                       "dest_port": 51000, "proto": "TCP",
                       "alert": {"gid": gid, "signature_id": sid, "signature": sig}})


SEEN_EVENTS = [(2210044, "SURICATA STREAM Packet with invalid timestamp"),
               (2210054, "SURICATA STREAM excessive retransmissions"),
               (2221036, "SURICATA HTTP Response excessive header repetition"),
               (2231000, "SURICATA QUIC failed decrypt"),
               (2210020, "SURICATA STREAM ESTABLISHED packet out of window"),
               (2210038, "SURICATA STREAM FIN out of window"),
               (2210016, "SURICATA STREAM CLOSEWAIT FIN out of window")]
SEEN_INFO = [(2014819, "ET INFO Packed Executable Download"),
             (2021076, "ET HUNTING SUSPICIOUS Dotted Quad Host MZ Response"),
             (2016149, "ET INFO Session Traversal Utilities for NAT (STUN Binding Request)")]
ATTACKS = [(2001219, "ET SCAN Potential SSH Scan"),
           (2019102, "ET DOS Possible SSDP Amplification Scan in Progress"),
           (1100001, "HYEONGI inbound telnet attempt"),
           (2008581, "ET P2P BitTorrent DHT ping request")]


def default_ignore():
    i = config.DEFAULTS["ids"]
    return Ignore(i["ignore_gids"], i["ignore_rules"], i["encrypted_ports"], i["payload_rule_prefixes"],
                  i["payload_block"], i["review_rules"], i["ignore_ranges"], i["review_prefixes"])


@pytest.mark.parametrize("sid,sig", SEEN_EVENTS)
def test_an_event_of_suricata_itself_is_ignored(sid, sig):
    al = parse_alert(eve(sid, sig))
    assert default_ignore()(al)
    assert Ignore()(al)                      # also where no config is passed (triage, tools)


@pytest.mark.parametrize("sid,sig", SEEN_INFO)
def test_an_informational_rule_is_review_only(sid, sig):
    ign, al = default_ignore(), parse_alert(eve(sid, sig))
    assert not ign(al) and ign.review_only(al)


@pytest.mark.parametrize("sid,sig", ATTACKS)
def test_an_attack_signature_still_blocks(sid, sig):
    ign, al = default_ignore(), parse_alert(eve(sid, sig))
    assert not ign(al) and not ign.review_only(al)


def test_the_range_ends_where_suricata_s_own_rules_end():
    ign = default_ignore()
    assert ign(parse_alert(eve(2200000, "SURICATA IPv4 packet too small")))
    assert ign(parse_alert(eve(2299999, "x")))
    assert not ign(parse_alert(eve(2199999, "x"))) and not ign(parse_alert(eve(2300000, "x")))
    assert not ign(parse_alert(eve(2210044, "x", gid=3)))       # another generator's rule


def test_the_stun_answer_stays_ignored_not_only_reviewed():
    al = parse_alert(eve(2016150, "ET INFO Session Traversal Utilities for NAT (STUN Binding Response)"))
    assert default_ignore()(al)


def test_ranges_and_prefixes_can_be_emptied():
    ign = Ignore(ranges=(), review_prefixes=())
    assert not ign(parse_alert(eve(2210044, "SURICATA STREAM Packet with invalid timestamp")))
    assert not ign.review_only(parse_alert(eve(2014819, "ET INFO Packed Executable Download")))


@pytest.mark.parametrize("text,want", [("1:2200000-2299999", (1, 2200000, 2299999)),
                                       ("2200000-2299999", (1, 2200000, 2299999)),
                                       ("3:7", (3, 7, 7))])
def test_a_range_is_read(text, want):
    assert alerts._range(text) == want


@pytest.mark.parametrize("text", ["1:9-3", "1:a-b", ""])
def test_a_range_that_cannot_be_read_is_refused(text):
    with pytest.raises(ValueError):
        alerts._range(text)


def bridge(tmp_path, lines):
    p = tmp_path / "eve.json"
    p.write_text("".join(l + "\n" for l in lines), encoding="utf-8")
    seen = []

    class Stop:                               # set once every line has been judged
        def is_set(self):
            return len(seen) >= len(lines)
    snort_bridge.run(str(p), None, from_start=True, log=lambda m: None, stop=Stop(),
                     on_event=lambda al, act: seen.append((al["sid"], act)), ignore=default_ignore())
    return seen


def test_the_bridge_blocks_only_on_the_attack_signature(tmp_path):
    seen = bridge(tmp_path, [eve(2210044, "SURICATA STREAM Packet with invalid timestamp", "203.0.113.1"),
                             eve(2014819, "ET INFO Packed Executable Download", "203.0.113.2"),
                             eve(2001219, "ET SCAN Potential SSH Scan", "203.0.113.3")])
    assert seen == [(2210044, "ignored"), (2014819, "review"), (2001219, "would-block")]


def test_the_review_is_told_the_same(tmp_path, capsys):
    from hyeongi import triage
    p = tmp_path / "eve.json"
    import datetime
    now = datetime.datetime.now().astimezone().strftime("%Y-%m-%dT%H:%M:%S.000000%z")
    p.write_text(eve(2210044, "SURICATA STREAM Packet with invalid timestamp", "203.0.113.1", when=now) + "\n"
                 + eve(2001219, "ET SCAN Potential SSH Scan", "203.0.113.3", when=now) + "\n", encoding="utf-8")
    assert triage.main(["--alert-file", str(p), "--settle", "0", "--print-prompt",
                        "--include-practice", "--last", "50"]) == 0
    out = capsys.readouterr().out
    assert "203.0.113.3" in out and "203.0.113.1" not in out


def test_what_is_not_blocked_on_is_named_when_the_bridge_starts():
    text = str(default_ignore())
    assert "1:2200000-2299999" in text and "ET INFO/ET HUNTING" in text
