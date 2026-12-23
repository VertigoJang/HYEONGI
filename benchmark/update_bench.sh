#!/usr/bin/env bash
# Control-plane benchmark: blocklist update cost per enforcement layer.
#
# For each layer (iptables linear, ipset, nftables set, eBPF hash map) and base
# size N it measures:
#   1. bulk load time of N entries (iptables-restore / ipset restore / nft -f /
#      bpftool batch)
#   2. latency of K single-entry adds and K single-entry deletes on top of the N
#      base entries, one command per entry -- the way CheckHook updates its
#      blocklist (nft add element / bpftool map update).
#
# Runs in a throw-away network namespace, so the host firewall, CheckHook's own
# table and Docker are not touched. Combinations run in random order per rep.
# The eBPF map is measured without an attached XDP program (control-plane only).
#
# Usage: sudo ./update_bench.sh [REPS] [K]          # default 3 reps, K=200
#        SIZES_HASH="100 10000" SIZES_LINEAR="100" sudo -E ./update_bench.sh 1 50
#        TIMEOUT=0 ...  -> sets without per-entry timeout (default: timeouts on,
#                          like CheckHook's nft set)
set -uo pipefail
SELF="$(readlink -f "$0")"; cd "$(dirname "$SELF")"
REPS="${1:-3}"; K="${2:-200}"
SIZES_HASH="${SIZES_HASH:-100 1000 10000 100000}"
SIZES_LINEAR="${SIZES_LINEAR:-100 1000 10000}"
TIMEOUT="${TIMEOUT:-1}"
NSNAME=chk_ubench; PIN=/sys/fs/bpf/ubench_bl; OUT=results_update; TMP=/tmp/ubench

# ---------------------------------------------------------------- outer part
if [ "${UB_INNER:-0}" != 1 ]; then
  [ "$(id -u)" -eq 0 ] || { echo "[x] run with sudo"; exit 1; }
  for t in iptables ipset nft bpftool ip nsenter shuf python3; do
    command -v "$t" >/dev/null || { echo "[x] missing: $t"; exit 1; }; done
  [ -n "${EPOCHREALTIME:-}" ] || { echo "[x] bash 5+ required"; exit 1; }
  mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
  ip netns del $NSNAME 2>/dev/null; ip netns add $NSNAME || exit 1
  [ -d "$OUT" ] && mv "$OUT" "$OUT.$(date +%H%M%S)"; mkdir -p "$OUT" "$TMP"
  echo "REPS=$REPS K=$K TIMEOUT=$TIMEOUT hash=[$SIZES_HASH] linear=[$SIZES_LINEAR]"
  # nsenter --net keeps the mount namespace, so /sys/fs/bpf stays visible
  UB_INNER=1 REPS=$REPS K=$K SIZES_HASH="$SIZES_HASH" SIZES_LINEAR="$SIZES_LINEAR" \
    TIMEOUT=$TIMEOUT nsenter --net=/run/netns/$NSNAME bash "$SELF" "$REPS" "$K"; rc=$?
  ip netns del $NSNAME 2>/dev/null; rm -f "$PIN"; rm -rf "$TMP"
  [ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER" "$OUT"
  echo "=== done (rc=$rc): $(ls "$OUT" | wc -l) files in $OUT ==="
  exit $rc
fi

# ---------------------------------------------------------------- inner part
ip link set lo up
# timing uses bash's $EPOCHREALTIME inline (no subshell/fork inside the timed span)
gen(){ python3 - "$1" "$2" << 'PY'
import sys, ipaddress
n=int(sys.argv[1]); b=int(ipaddress.ip_address(sys.argv[2]))
for i in range(n): print(ipaddress.ip_address(b+i))
PY
}
if [ "$TIMEOUT" = 1 ]; then NFT_FLAGS="flags timeout;"; NFT_TO=" timeout 1h"
  IPSET_CR="timeout 0"; IPSET_TO=" timeout 3600"
else NFT_FLAGS=""; NFT_TO=""; IPSET_CR=""; IPSET_TO=""; fi
VAL="value 0 0 0 0 0 0 0 0"

setup(){ case $1 in
  ipt)   iptables -N UBENCH && iptables -I INPUT 1 -j UBENCH ;;
  ipset) ipset create ubset hash:ip maxelem 300000 $IPSET_CR &&
         iptables -I INPUT 1 -m set --match-set ubset src -p udp -j DROP ;;
  nft)   nft add table ip ubench &&
         nft "add set ip ubench blockset { type ipv4_addr; $NFT_FLAGS }" &&
         nft 'add chain ip ubench input { type filter hook input priority -150; }' &&
         nft 'add rule ip ubench input ip saddr @blockset drop' ;;
  xdp)   rm -f $PIN; bpftool map create $PIN type hash key 4 value 8 entries 200000 name ubench_bl ;;
esac; }
teardown(){ case $1 in
  ipt)   iptables -D INPUT -j UBENCH; iptables -F UBENCH; iptables -X UBENCH ;;
  ipset) iptables -D INPUT -m set --match-set ubset src -p udp -j DROP; ipset destroy ubset ;;
  nft)   nft delete table ip ubench ;;
  xdp)   rm -f $PIN ;;
esac 2>/dev/null; return 0; }
prep(){ local L=$1 src=$2 dst=$3; case $L in   # build bulk-load input (not timed)
  ipt)   { echo "*filter"; echo ":UBENCH - [0:0]"
           sed 's/.*/-A UBENCH -s & -p udp -j DROP/' "$src"; echo COMMIT; } > "$dst" ;;
  ipset) sed "s/.*/add ubset &$IPSET_TO/" "$src" > "$dst" ;;
  nft)   { echo "add element ip ubench blockset {"
           sed "s/\$/$NFT_TO/" "$src" | paste -sd, -; echo "}"; } > "$dst" ;;
  xdp)   awk -F. -v p="$PIN" -v v="$VAL" '{print "map update pinned " p " key " $1" "$2" "$3" "$4 " " v}' "$src" > "$dst" ;;
esac; }
load(){ case $1 in
  ipt)   iptables-restore --noflush < "$2" ;;
  ipset) ipset restore < "$2" ;;
  nft)   nft -f "$2" ;;
  xdp)   bpftool batch file "$2" > /dev/null ;;
esac; }
addone(){ case $1 in
  ipt)   iptables -A UBENCH -s "$2" -p udp -j DROP ;;
  ipset) ipset add ubset "$2"$IPSET_TO ;;
  nft)   nft add element ip ubench blockset "{ $2$NFT_TO }" ;;
  xdp)   bpftool map update pinned $PIN key ${2//./ } $VAL ;;
esac; }
delone(){ case $1 in
  ipt)   iptables -D UBENCH -s "$2" -p udp -j DROP ;;
  ipset) ipset del ubset "$2" ;;
  nft)   nft delete element ip ubench blockset "{ $2 }" ;;
  xdp)   bpftool map delete pinned $PIN key ${2//./ } ;;
esac; }
count(){ case $1 in   # entries currently loaded (sanity check, not timed)
  ipt)   iptables -S UBENCH | grep -c -- '^-A' ;;
  ipset) ipset list ubset -terse | awk -F': ' '/Number of entries/{print $2}' ;;
  nft)   nft -j list set ip ubench blockset | python3 -c 'import sys,json
d=json.load(sys.stdin)["nftables"]; print(sum(len(x["set"].get("elem",[])) for x in d if "set" in x))' ;;
  xdp)   bpftool -j map dump pinned $PIN | python3 -c 'import sys,json; print(len(json.load(sys.stdin)))' ;;
esac; }

# input files: base sets per N, K new IPs, bulk-load files per (layer, N)
gen "$K" 10.230.0.0 > $TMP/new.txt
ALLN=$(printf '%s\n' $SIZES_HASH $SIZES_LINEAR | sort -nu)
for N in $ALLN; do gen "$N" 10.210.0.0 > $TMP/base_$N.txt; done
combos=()
for N in $SIZES_LINEAR; do combos+=("ipt:$N"); done
for L in ipset nft xdp; do for N in $SIZES_HASH; do combos+=("$L:$N"); done; done
for c in "${combos[@]}"; do L=${c%%:*}; N=${c##*:}; prep $L $TMP/base_$N.txt $TMP/load_${L}_$N.txt; done

for L in ipt ipset nft xdp; do teardown $L; done
for r in $(seq 1 "$REPS"); do
  echo "########## rep $r/$REPS ##########"
  for c in $(printf '%s\n' "${combos[@]}" | shuf); do
    L=${c%%:*}; N=${c##*:}; csv="$OUT/${L}_n${N}_r${r}.csv"
    teardown $L; setup $L || { echo "[x] setup $L failed"; exit 1; }
    echo "op,ip,us,rc" > "$csv"
    t0=${EPOCHREALTIME/[.,]/}; load $L $TMP/load_${L}_$N.txt; rc=$?; t1=${EPOCHREALTIME/[.,]/}
    echo "bulk,,$((t1-t0)),$rc" >> "$csv"
    got=$(count $L); [ "$got" = "$N" ] || echo "  [!] $L N=$N: loaded $got entries"
    while read -r ip; do
      t0=${EPOCHREALTIME/[.,]/}; addone $L "$ip"; rc=$?; t1=${EPOCHREALTIME/[.,]/}
      echo "add,$ip,$((t1-t0)),$rc" >> "$csv"
    done < $TMP/new.txt
    got=$(count $L); [ "$got" = "$((N+K))" ] || echo "  [!] $L N=$N: after adds $got entries"
    while read -r ip; do
      t0=${EPOCHREALTIME/[.,]/}; delone $L "$ip"; rc=$?; t1=${EPOCHREALTIME/[.,]/}
      echo "del,$ip,$((t1-t0)),$rc" >> "$csv"
    done < $TMP/new.txt
    teardown $L
    med(){ awk -F, -v o="$1" '$1==o{print $3}' "$csv" | sort -n | awk '{a[NR]=$1} END{printf "%.2f", a[int(NR/2)+1]/1000}'; }
    printf "  %-5s N=%-6s bulk=%9.1f ms  add_med=%7s ms  del_med=%7s ms  errors=%d\n" "$L" "$N" \
      "$(awk -F, '$1=="bulk"{print $3/1000}' "$csv")" "$(med add)" "$(med del)" \
      "$(awk -F, 'NR>1 && $4!=0{e++} END{print e+0}' "$csv")"
  done
done
