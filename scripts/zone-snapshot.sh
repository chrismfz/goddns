#!/bin/sh
# zone-snapshot.sh <dir> — read-only: export every master zone named serves
# (live, via AXFR: `goddns zone <z> -export`) into <dir>/<zone>.zone, for a
# before/after-deploy diff:
#
#   scripts/zone-snapshot.sh /root/deploy-snap/before
#   ... upgrade / migrate ...
#   scripts/zone-snapshot.sh /root/deploy-snap/after
#   diff -r /root/deploy-snap/before /root/deploy-snap/after
#
# Dynamic zones (ddns.*, _acme-challenge.*) may differ legitimately; every
# static zone (myip.gr, the reverse zones, ...) must be identical unless the
# change was meant to edit it. Writes nothing outside <dir>.
set -eu
dir=${1:?usage: zone-snapshot.sh <dir>}
mkdir -p "$dir"
named-checkconf -p | awk '/^zone "/{z=$2; gsub(/"/,"",z)} /type (master|primary);/{if(z!="")print z; z=""}' | sort -u |
while read -r z; do
	# drop the export's "; taken <timestamp>" line so two snapshots of an
	# unchanged zone are byte-identical
	if goddns zone "$z" -export 2>"$dir/$z.err" | grep -v '^; taken ' >"$dir/$z.zone" && [ ! -s "$dir/$z.err" ]; then
		rm -f "$dir/$z.err"
		printf '%-40s %5s lines\n' "$z" "$(wc -l <"$dir/$z.zone")"
	else
		printf '%-40s FAILED: %s\n' "$z" "$(head -1 "$dir/$z.err")"
	fi
done
