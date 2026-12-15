"""The ML detector does not judge a flow to a multicast or broadcast address.

A neighbour's mDNS, SSDP or DHCP packet starts a "connection" whose source is
not this host, so the detector gave it a score. Its destination is not this
host either: the flow logs give such a row no direction, and the training data
(`dir` in) has none of them. Seen on the home network on 2026-12-13: of the 18
rows without a direction in two recordings, 9 were such packets."""
import sys
import types

import pytest

from hyeongi import ml_detector
from hyeongi.flowpart import START
from hyeongi.policy import to_everyone

ME, NEIGHBOUR, SERVER = "192.168.35.33", "192.168.35.166", "203.0.113.7"


@pytest.mark.parametrize("dst", ["224.0.0.251", "239.255.255.250", "224.0.0.1", "255.255.255.255",
                                 "0.0.0.0", "ff02::fb", "ff02::1", "FF02::C", "::"])
def test_multicast_and_limited_broadcast_are_told_from_the_address_alone(dst):
    assert to_everyone(dst) is True and to_everyone(dst, own={ME}) is True


@pytest.mark.parametrize("dst", [ME, SERVER, "192.168.35.1", "2001:db8::1", "fe80::1", "not an address", None])
def test_an_ordinary_address_is_not(dst):
    assert to_everyone(dst) is False and to_everyone(dst, own={ME}) is False


def test_a_directed_broadcast_needs_this_hosts_addresses():
    assert to_everyone("192.168.35.255") is False                    # nothing to check it against
    assert to_everyone("192.168.35.255", own={ME}) is True
    assert to_everyone("10.0.0.255", own={"10.0.0.255"}) is False    # this host's own address in a wider network
    assert to_everyone("2001:db8::255", own={ME}) is False           # IPv6 has no broadcast


def udp(src, sport, dst, dport, at):
    return types.SimpleNamespace(src_ip=src, src_port=sport, dst_ip=dst, dst_port=dport, protocol=17,
                                 bidirectional_first_seen_ms=at * 1000, bidirectional_last_seen_ms=at * 1000,
                                 src2dst_packets=1)


def run(monkeypatch, flows, **kw):
    nfstream = types.ModuleType("nfstream")
    nfstream.NFStreamer = lambda **k: iter(flows)
    monkeypatch.setitem(sys.modules, "nfstream", nfstream)
    judged, logged, actions = [], [], []
    monkeypatch.setattr(ml_detector, "attack_proba", lambda clf, f: judged.append(f.dst_ip) or 0.99)
    ml_detector.run("wlan0", clf=object(), log=lambda line: None, clock=lambda: 0,
                    on_flow=lambda f, part, starter: logged.append((f.dst_ip, part)),
                    on_event=lambda alert, action: actions.append((alert["src"], action)), **kw)
    return judged, logged, actions


def test_what_a_neighbour_says_to_everyone_is_logged_but_not_judged(monkeypatch):
    flows = [udp(NEIGHBOUR, 5353, "224.0.0.251", 5353, 0),            # mDNS
             udp(NEIGHBOUR, 40000, "239.255.255.250", 1900, 1),       # SSDP
             udp("0.0.0.0", 68, "255.255.255.255", 67, 2),            # DHCP
             udp(NEIGHBOUR, 138, "192.168.35.255", 138, 3),           # directed broadcast
             udp("fe80::1", 5353, "ff02::fb", 5353, 4),               # mDNS over IPv6
             udp(SERVER, 40001, ME, 53, 5)]                           # to this host
    judged, logged, actions = run(monkeypatch, flows, own={ME})
    assert [d for d, part in logged] == [f.dst_ip for f in flows] and {part for d, part in logged} == {START}
    assert judged == [ME]
    assert actions == [(SERVER, "would-block")]


def test_without_this_hosts_addresses_only_the_form_counts(monkeypatch):
    flows = [udp(NEIGHBOUR, 5353, "224.0.0.251", 5353, 0),
             udp(NEIGHBOUR, 138, "192.168.35.255", 138, 1),
             udp(SERVER, 40001, ME, 53, 2)]
    judged, _, _ = run(monkeypatch, flows)                           # hyeongi.ml_detector run on its own
    assert judged == ["192.168.35.255", ME]
