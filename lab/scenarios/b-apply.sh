#!/bin/sh
# Runs on Router B (OpenWrt busybox). scenario.ps1 prepends the wanted state as
# shell variables and pipes the result through `ssh mango-b sh -s`:
#
#   DNS_HOSTS='login.airport-wipkingen.com pay.airport-wipkingen.com'
#   FAS='login.airport-wipkingen.com'
#   BLOCK_MAP=0            # 1 = reject B's clients' TCP to the map server (S7)
#   SSID='Wipkingen Airport Free'
#
# It changes only what differs from that state, in one SSH session, then checks
# the result:
#   - DNS: the dnsmasq address list; dnsmasq is restarted only if it changed.
#   - Portal: the openNDS FAS host; openNDS is restarted only if it changed (a
#     restart takes up to ~2 min on the Mango; the script waits for it).
#   - S7: one nft rule in fw4's forward_lan chain, no fw4 reload (a reload makes
#     openNDS respawn, which also takes ~2 min).
#   - SSID: `wifi reload` only if it changed.
# Without an openNDS restart, every client is logged out of openNDS instead, so
# the next run starts at the login page. Exits 1 if a check fails.

ATTACKER=192.168.137.20
LAN_IP=192.168.247.1
MAP_IP=192.168.137.1
MAP_PORT=1234

say() { echo "B: $*"; }
fail=0
[ -n "$DNS_HOSTS" ] && [ -n "$FAS" ] && [ -n "$SSID" ] || { say "FAILED: DNS_HOSTS, FAS or SSID not set"; exit 2; }

# ---- DNS --------------------------------------------------------------------
want="/status.client/$LAN_IP"
for h in $DNS_HOSTS; do want="$want /$h/$ATTACKER"; done
sorted() { echo "$1" | tr ' ' '\n' | grep -v '^$' | sort | tr '\n' ' '; }
if [ "$(sorted "$want")" = "$(sorted "$(uci -q get dhcp.@dnsmasq[0].address)")" ]; then
	say "DNS unchanged"
else
	while uci -q delete dhcp.@dnsmasq[0].address; do :; done
	for a in $want; do uci add_list dhcp.@dnsmasq[0].address="$a"; done
	uci commit dhcp
	/etc/init.d/dnsmasq restart >/dev/null 2>&1 </dev/null
	say "DNS set: $DNS_HOSTS -> $ATTACKER (dnsmasq restarted)"
fi

# ---- S7: block the map server ------------------------------------------------
# An older scenario.ps1 made this a uci firewall rule; drop it (one-off fw4 reload).
if uci -q get firewall.geckoblock >/dev/null; then
	uci delete firewall.geckoblock
	uci commit firewall
	/etc/init.d/firewall reload >/dev/null 2>&1 </dev/null
	say "removed the old uci S7 rule (firewall reloaded once)"
fi
block_handles() {
	nft -a list chain inet fw4 forward_lan 2>/dev/null | awk '/geckoblock/{print $NF}'
}
if [ "$BLOCK_MAP" = 1 ]; then
	if [ -n "$(block_handles)" ]; then
		say "map block unchanged (on)"
	else
		nft insert rule inet fw4 forward_lan ip daddr $MAP_IP tcp dport $MAP_PORT counter reject comment '"geckoblock"' \
			&& say "map block on: clients can't reach $MAP_IP:$MAP_PORT" || { say "FAILED to add the map block"; fail=1; }
	fi
else
	h=$(block_handles)
	if [ -n "$h" ]; then
		for x in $h; do nft delete rule inet fw4 forward_lan handle "$x"; done
		say "map block off"
	fi
fi

# ---- SSID -------------------------------------------------------------------
if [ "$(uci -q get wireless.wifi2g.ssid)" = "$SSID" ]; then
	say "SSID unchanged ($SSID)"
else
	uci set wireless.wifi2g.ssid="$SSID"
	uci commit wireless
	wifi reload
	say "SSID set: $SSID (wifi reloaded)"
fi

# ---- openNDS ----------------------------------------------------------------
# procd's record of openNDS's main pid (pidof also lists its forked helpers).
nds_pid() { ubus call service list '{"name":"opennds"}' 2>/dev/null | jsonfilter -e '@.opennds.instances.*.pid' 2>/dev/null; }
nds_answers() { ndsctl json 2>/dev/null | grep -q client_list_length; }
restart=0
if [ "$(uci -q get opennds.@opennds[0].fasremotefqdn)" != "$FAS" ]; then
	uci set opennds.@opennds[0].fasremotefqdn="$FAS"; restart=1
fi
if [ "$(uci -q get opennds.@opennds[0].fasremoteip)" != "$ATTACKER" ]; then
	uci set opennds.@opennds[0].fasremoteip="$ATTACKER"; restart=1
fi
if [ $restart = 1 ]; then
	uci commit opennds
	say "portal host set: $FAS; restarting openNDS (takes up to ~2 min)"
	old=$(nds_pid)
	# Detached from this SSH session's stdout/stdin, or ssh waits for the daemon.
	/etc/init.d/opennds restart >/dev/null 2>&1 </dev/null
	# `restart` returns while the old instance is still exiting (and still
	# answering ndsctl): wait for a new main pid, then for it to finish starting.
	i=0
	while p=$(nds_pid); [ -z "$p" ] || [ "$p" = "$old" ]; do
		[ $i -ge 60 ] && break; sleep 2; i=$((i + 1))
	done
	i=0
	until logread | grep -q "opennds\[$(nds_pid)\]: openNDS is now running" || [ $i -ge 90 ]; do sleep 2; i=$((i + 1)); done
else
	say "portal host unchanged ($FAS)"
fi
i=0
until nds_answers || [ $i -ge 15 ]; do sleep 2; i=$((i + 1)); done   # also rides out "ndsctl thread is busy"
if nds_answers; then
	[ $restart = 1 ] && say "openNDS running again"
	if [ $restart = 0 ]; then
		n=0
		for m in $(ndsctl json 2>/dev/null | awk -F'"' '/"mac":/{m=$4} /"state":"Authenticated"/{print m}'); do
			ndsctl deauth "$m" >/dev/null 2>&1 && n=$((n + 1))
		done
		say "logged out $n client(s), the next connection starts at the login page"
	fi
else
	say "FAILED: openNDS is not answering"; fail=1
fi

# ---- checks -----------------------------------------------------------------
i=0
while ! nslookup status.client 127.0.0.1 >/dev/null 2>&1 && [ $i -lt 10 ]; do sleep 1; i=$((i + 1)); done
for h in $DNS_HOSTS; do
	if nslookup "$h" 127.0.0.1 2>/dev/null | grep -q "Address.*$ATTACKER"; then
		say "check ok: $h resolves to $ATTACKER"
	else
		say "check FAILED: $h does not resolve to $ATTACKER"; fail=1
	fi
done
got=$(uci -q get opennds.@opennds[0].fasremotefqdn)
[ "$got" = "$FAS" ] && say "check ok: portal host $got" || { say "check FAILED: portal host is $got"; fail=1; }
exit $fail
