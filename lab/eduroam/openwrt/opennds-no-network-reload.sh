#!/bin/sh
# openNDS 10.3.1's init script runs `libopennds.sh ipv6_routing block` on every
# start and `ipv6_routing allow` on every stop, and both end in
# `service network reload`. On the Mango (MT7628, rt3050-esw switch) a network
# reload re-applies the switch config, which drops every Ethernet port for ~5 s.
# One "restart openNDS" therefore cascaded:
#   - both ports of the restarting router went down, and so did the A-B cable;
#   - B's DHCP uplink went down and up, and A's wan6 went down and up;
#   - each "ifup" reloads that router's firewall (hotplug 20-firewall);
#   - each firewall reload makes openNDS exit and respawn (its fwhook);
#   - for up to a minute, SSH to B (a ProxyJump through A) stalled.
# That is why scenario switches and "Restart openNDS" hung or half-applied.
#
# The lab has no IPv6 upstream: wan6 is proto none, committed. Blocking IPv6
# routing, what `ipv6_routing block` sets up, is therefore already the
# permanent state, so this makes ipv6_routing a no-op. It is idempotent.
#
# Install on each router (re-run after reinstalling or upgrading opennds):
#   ssh mango-a sh -s < lab/eduroam/openwrt/opennds-no-network-reload.sh
#   ssh mango-b sh -s < lab/eduroam/openwrt/opennds-no-network-reload.sh

F=/usr/lib/opennds/libopennds.sh
MARK='GECKO lab: no network reload'

if uci -q get network.wan6 >/dev/null && [ "$(uci -q get network.wan6.proto)" != none ]; then
	uci set network.wan6.proto=none
	uci commit network
	echo "set network.wan6.proto=none"
fi

if grep -q "$MARK" "$F"; then
	echo "$F already patched"
else
	sed -i '/^elif \[ "\$1" = "ipv6_routing" \]; then$/a\
	exit 0 # GECKO lab: no network reload (lab/eduroam/openwrt/opennds-no-network-reload.sh)' "$F"
	grep -q "$MARK" "$F" || { echo "ipv6_routing not found in $F: not patched"; exit 1; }
	echo "patched $F"
fi
grep -q "$F" /etc/sysupgrade.conf 2>/dev/null || echo "$F" >> /etc/sysupgrade.conf
grep -n -A1 '"ipv6_routing" \]' "$F"
