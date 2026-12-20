"""Header captures: old ones go when capture.headers_keep_days says so, and one
run's ring and the earlier runs share the size cap (rc77)."""
import os

from hyeongi import config, headers

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOW = 1_800_000_000


def make(tmp_path, name, days_old):
    p = tmp_path / name
    p.write_bytes(b"x")
    os.utime(p, (NOW - days_old * 86400, NOW - days_old * 86400))
    return str(p)


def test_files_older_than_the_days_go_and_the_newest_stays(tmp_path):
    old = [make(tmp_path, f"benign-20261201-000000.pcap{i:02d}", 20 - i) for i in range(3)]
    kept = make(tmp_path, "benign-20261210-000000.pcap00", 13)
    other = make(tmp_path, "flows-20261201-000000.csv", 30)
    assert headers.prune(14, str(tmp_path), now=NOW) == old
    assert sorted(os.listdir(tmp_path)) == sorted(os.path.basename(p) for p in (kept, other))


def test_the_file_being_written_is_never_removed(tmp_path):
    only = make(tmp_path, "benign-20261101-000000.pcap00", 40)
    assert headers.prune(14, str(tmp_path), now=NOW) == [] and os.path.exists(only)
    assert headers.prune(0, str(tmp_path), now=NOW) == []
    assert headers.prune(14, str(tmp_path / "missing"), now=NOW) == []


def test_nothing_is_removed_unless_the_config_says_so():
    assert config.DEFAULTS["capture"]["headers_keep_days"] == 0


def test_the_ring_and_the_earlier_runs_share_the_cap():
    unit = open(os.path.join(ROOT, "packaging", "hyeongi-capture.service"), encoding="utf-8").read()
    assert "-C 25 -W __RING__ " in unit and "tail -n +__KEEPOLD__ " in unit and "-W 40" not in unit
    sh = open(os.path.join(ROOT, "packaging", "install-capture.sh"), encoding="utf-8").read()
    assert "RING=$(( MAXFILES / 2 ))" in sh and "KEEPOLD=$(( RING + 1 ))" in sh
    assert 's|__RING__|$RING|g' in sh and 's|__KEEPOLD__|$KEEPOLD|g' in sh
