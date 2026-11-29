"""Which part of a connection a flow record is, and who started the connection.

nfstream cuts one connection into several records: after `idle` seconds without
a packet, and every `active` seconds. Each record names as its source whoever
sent the first packet of that record, so the later pieces of a download this
host started look like flows "from" the server. Origins remembers who started
each connection and says for every record:

  start  the connection starts in this record (TCP: the source sent a SYN that
         is not a SYN-ACK, and the other end is not in the middle of talking;
         anything else: no record of this connection lately). Also a TCP record
         of segments that belong to no connection (see belongs_nowhere): a
         FIN, NULL or Xmas probe
  cont   a later piece of a connection seen before; the starter is the one
         remembered from its first record
  mid    a TCP record without that SYN and without an earlier record (the
         connection is older than this run): nobody knows who started it

The ML detector only judges "start" records, and `dir` in the flow logs comes
from the starter, not from the source of the record.
"""
import collections

START, CONT, MID = "start", "cont", "mid"
TCP = 6


def _n(v):
    try:
        return int(float(v or 0))
    except (TypeError, ValueError):
        return 0


def starts_here(syn, ack, packets, back_syn=0, back_packets=0, back_rst=0):
    """True when a TCP connection starts in a record. From the source's packets:
    it sent a SYN, and not every packet of it carried ACK (a SYN-ACK does, so a
    record that begins with the server's answer is not a start).

    back_*: the SYN, all and RST packets of the other end. nfstream counts flags
    per direction only, so a server's SYN-ACK followed by an RST without ACK
    looks like the above. The other end tells them apart: whoever is answered a
    real SYN sends a SYN of its own, an RST, or nothing. If it sent other packets
    and no SYN, it is in the middle of a connection it started itself, and the
    record begins with the answer to it."""
    if not (_n(syn) > 0 and _n(ack) < _n(packets)):
        return False
    return not (_n(back_syn) == 0 and _n(back_packets) > _n(back_rst))


def belongs_nowhere(syn, ack, rst, packets):
    """True when the source's packets can be part of no TCP connection: it sent
    some, and none of them carried SYN, ACK or RST. Once a connection exists
    every segment carries ACK (RFC 9293), so what is left are probes: FIN, NULL
    and Xmas scans. An ACK scan carries ACK and is not told apart here from a
    late packet of a connection this run did not see start."""
    return _n(packets) > 0 and _n(syn) == 0 and _n(ack) == 0 and _n(rst) == 0


class Origins:
    """Who started each connection seen lately. tcp_ttl / other_ttl: seconds
    without a packet after which a connection is forgotten; limit: connections
    remembered at most (the ones idle longest go first)."""

    def __init__(self, tcp_ttl=3600, other_ttl=300, limit=50000):
        self.tcp_ttl, self.other_ttl, self.limit = tcp_ttl, other_ttl, limit
        self._seen = collections.OrderedDict()      # connection -> (starter or None, last packet in s)

    def __len__(self):
        return len(self._seen)

    def classify(self, protocol, src, src_port, dst, dst_port, first_ms=0, last_ms=0,
                 syn=0, ack=0, packets=0, back_syn=0, back_packets=0, back_rst=0, rst=0):
        """(part, starter) of one record. starter is an address, or None for "mid".
        first_ms / last_ms: when its first and last packet were seen; syn / ack /
        rst / packets: the source-to-destination counters of the record; back_*:
        the destination-to-source ones (see starts_here)."""
        a, b = (str(src), _n(src_port)), (str(dst), _n(dst_port))
        proto = _n(protocol)
        key = (proto,) + (a + b if a <= b else b + a)
        first = _n(first_ms) / 1000.0
        last = max(_n(first_ms), _n(last_ms)) / 1000.0
        tcp = proto == TCP
        old = self._seen.get(key)
        if old is not None and first - old[1] > (self.tcp_ttl if tcp else self.other_ttl):
            old = None                               # too long ago: not the same connection
        if tcp and starts_here(syn, ack, packets, back_syn, back_packets, back_rst):
            part, starter = START, a[0]
        elif old is not None and old[0] is not None:
            part, starter = CONT, old[0]
        elif tcp and belongs_nowhere(syn, ack, rst, packets):
            part, starter = START, a[0]              # a probe: its source began it
        elif tcp:
            part, starter = MID, None
        else:
            part, starter = START, a[0]
        self._seen[key] = (starter, last)
        self._seen.move_to_end(key)
        if len(self._seen) > self.limit:
            self._seen.popitem(last=False)
        return part, starter

    def of(self, flow):
        """classify() for an nfstream flow."""
        def g(name):
            return getattr(flow, name, 0)
        return self.classify(g("protocol"), flow.src_ip, g("src_port"), flow.dst_ip, g("dst_port"),
                             g("bidirectional_first_seen_ms"), g("bidirectional_last_seen_ms"),
                             g("src2dst_syn_packets"), g("src2dst_ack_packets"), g("src2dst_packets"),
                             g("dst2src_syn_packets"), g("dst2src_packets"), g("dst2src_rst_packets"),
                             g("src2dst_rst_packets"))


def log_dir(own, flow, starter):
    """`dir` for the flow logs: "out" when this host started the connection, "in"
    when the other side did, "" when that is not known. own: netinfo.Direction."""
    if starter is None:
        return ""
    other = flow.dst_ip if str(flow.src_ip) == starter else flow.src_ip
    return own(starter, other)
