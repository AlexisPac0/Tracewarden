#!/bin/bash
# as root in the machine: how long until nftables that is stopped is told
export LC_ALL=C.UTF-8; T=tracewarden; source <(sed '/^case /,$d' /root/guest.sh); B=TW-NET-028
wait_(){ local b=$1 t=$(date +%s%N) i; for i in $(seq 200); do [ "$(count $B)" -gt "$b" ] && { echo "told after $(( ($(date +%s%N)-t)/1000000 )) ms: $2"; latest | grep NET-028 | tail -1; return; }; sleep .5; done; echo "NOT TOLD in 100 s: $2"; }
rpm -q nftables || dnf -y -q install nftables; sleep 130; cat /var/lib/tracewarden-sensor/firewall.json; echo
systemctl start nftables; sleep 12; systemctl kill -s KILL firewalld; systemctl reset-failed firewalld; sleep 75; systemctl is-active firewalld nftables; cat /var/lib/tracewarden-sensor/firewall.json; echo; echo "so far: $(count $B)"
systemctl reload nftables; sleep 16; echo "after a reload: $(count $B)"
for n in 1 2 3; do b=$(count $B); echo "== stop $n at $(date +%T)"; systemctl stop nftables; wait_ $b "systemctl stop nftables"; systemctl start nftables; sleep 140; done
b=$(count $B); echo "== nft flush"; nft flush ruleset; wait_ $b "nft flush ruleset"
$T status --json | jq -c '.alerts.latest[]|select(.feature=="TW-NET-028")|[.time,.seq,.key,.values]' | cut -c1-400; journalctl -u tw-core -u tw-sensor --no-pager -o cat | grep -a "NET-028\|firewall" | cut -c1-300 | tail -12
