#!/bin/sh
# Make an OpenWrt 24.10 router show AdGuard Home each device's own address.
#
# Run on the router. Every setting has a page in the web interface (README.md).
# It is applied the way the web interface's Save & Apply does it: the router puts
# the old settings back after 45 seconds unless confirmed.
#
#   sh apply.sh ADGUARD_IP APP_IP CHILDREN_NET
#   sh apply.sh confirm
#
# Example: sh apply.sh 192.168.10.2 192.168.10.3 192.168.20.0/24
# The first port forward must be the one that catches port 53 from the lan zone.
set -eu

seconds=45
session_file=/tmp/apply-session

call() {  # call OBJECT METHOD JSON-MEMBERS
    ubus call "$1" "$2" "{\"ubus_rpc_session\":\"$session\",$3}"
}

if [ "${1:-}" = confirm ]; then
    session=$(cat "$session_file")
    ubus call uci confirm "{\"ubus_rpc_session\":\"$session\"}"
    rm "$session_file"
    echo "confirmed: the new settings stay"
    exit 0
fi

if [ $# -ne 3 ]; then
    echo "usage: sh apply.sh ADGUARD_IP APP_IP CHILDREN_NET | confirm" >&2
    exit 2
fi
adguard=$1 app=$2 children=$3

if [ "$(uci -q get 'firewall.@redirect[0].src_dport')" != 53 ]; then
    echo "the first port forward does not catch port 53" >&2
    exit 1
fi

session=$(ubus call session create '{"timeout":600}' | jsonfilter -e '@.ubus_rpc_session')
call session grant '"scope":"uci","objects":[["*","read"],["*","write"]]'
staged=/var/run/rpcd/uci-$session
mkdir -p "$staged"
echo "$session" > "$session_file"

put() {
    uci -P "$staged" set "$1"
}

# Network > Firewall > Port Forwards: IPv4 DNS goes to AdGuard, wherever it was sent.
put "firewall.@redirect[0].family=ipv4"
put "firewall.@redirect[0].proto=tcp udp"
put "firewall.@redirect[0].dest=wan"
put "firewall.@redirect[0].dest_ip=$adguard"
put "firewall.@redirect[0].dest_port=53"
put "firewall.@redirect[0].reflection=0"
# IPv6 DNS stays on the router, which asks AdGuard under its own address.
put "firewall.dns6=redirect"
put "firewall.dns6.name=Intercept-DNS-IPv6"
put "firewall.dns6.target=DNAT"
put "firewall.dns6.family=ipv6"
put "firewall.dns6.proto=tcp udp"
put "firewall.dns6.src=lan"
put "firewall.dns6.src_dport=53"

# Network > Firewall > NAT Rules: do not replace the device's address.
keep_address() {  # keep_address SECTION NAME DESTINATION
    put "firewall.$1=nat"
    put "firewall.$1.name=$2"
    put "firewall.$1.family=ipv4"
    put "firewall.$1.proto=all"
    put "firewall.$1.src=wan"
    put "firewall.$1.src_ip=$children"
    put "firewall.$1.dest_ip=$3"
    put "firewall.$1.target=ACCEPT"
}
keep_address keepadguard Keep-address-AdGuard "$adguard"
keep_address keepapp Keep-address-profile-app "$app"

# Network > Interfaces > lan > DHCP Server > IPv6 Settings: Local IPv6 DNS server.
put "dhcp.lan.dns_service=0"

call uci apply "\"rollback\":true,\"timeout\":$seconds"
echo "applied; undone in $seconds seconds unless you run: sh apply.sh confirm"
