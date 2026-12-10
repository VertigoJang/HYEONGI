"""Default ids.ignore_rules: rules seen blocking ordinary traffic on the test machines."""
from hyeongi import config
from hyeongi.alerts import Ignore, parse_alert

STUN = ('{"timestamp":"2026-12-10T16:02:00.000000+0900","event_type":"alert",'
        '"src_ip":"205.147.105.30","src_port":3478,"dest_ip":"192.168.35.33","dest_port":41641,'
        '"proto":"UDP","alert":{"action":"allowed","gid":1,"signature_id":2016150,"rev":2,'
        '"signature":"ET INFO Session Traversal Utilities for NAT (STUN Binding Response)",'
        '"category":"Attempted User Privilege Gain","severity":1}}')


def test_stun_answer_from_a_server_this_host_asked_never_blocks():
    ids = config.DEFAULTS["ids"]
    ignore = Ignore(ids["ignore_gids"], ids["ignore_rules"])
    al = parse_alert(STUN)
    assert al and al["src"] == "205.147.105.30"
    assert ignore(al)
