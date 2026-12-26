#!/bin/sh
# Make an OpenWrt 24.10 router show AdGuard Home each device's own address.
#
# Run on the router. Every setting has a page in the web interface (README.md).
# It is applied the way the web interface's Save & Apply does it: the router puts
# the old settings back after 45 seconds unless confirmed. If the power goes before
# that, the router puts them back when it starts.
#
#   sh apply.sh ADGUARD_IP APP_IP CHILDREN_NET
#   sh apply.sh confirm     keep it; refused until a device gets answers through it
#   sh apply.sh undo        hide the devices from AdGuard again. Then nothing depends
#                           on the route back, the app, or the profiles
#
# Example: sh apply.sh 192.168.10.2 192.168.10.3 192.168.20.0/24
# The first port forward must be the one that catches port 53 from the lan zone.
set -eu

seconds=45
setup=${SETUP_HOST:-setup.home.arpa}  # the setup page's name, as in /etc/modes.env
# Only while a change waits for confirm: the settings from before it, and its session.
unconfirmed=/etc/apply-unconfirmed
at_boot=/etc/init.d/apply-undo
cannot_save="The router cannot save settings. Its storage or memory is probably full; see: df -h /overlay /tmp. Free some, then run this again."

fail() {
    echo "$*" >&2
    exit 1
}
call() {  # call OBJECT METHOD JSON-MEMBERS
    ubus call "$1" "$2" "{\"ubus_rpc_session\":\"$session\",$3}"
}
is_address() {
    echo "$1" | awk -F. '{ if (NF != 4) exit 1; for (i = 1; i <= 4; i++) if ($i !~ /^[0-9]+$/ || $i > 255) exit 1 }'
}
answers() {  # answers IP [FROM]: does it reply, to this address of the router's?
    ping -c 1 -W 2 ${2:+-I "$2"} "$1" >/dev/null 2>&1
}
answers_dns() {  # also when it says that it cannot find the name, as without internet
    nslookup -type=a "$setup" "$1" 2>&1 | grep -qE "^Address: |can't find"
}
device_got_answer() {  # device_got_answer IP: from this server, sent to the device's own address
    own=$(ip -4 -o addr show | awk '{ sub("/.*", "", $4); printf " %s ", $4 }')
    awk -v server="src=$1" -v own="$own" '/ dport=53 / && !/UNREPLIED/ {
        n = 0
        for (i = 1; i <= NF; i++) if ($i ~ /^src=/) { from[++n] = $i; to[n] = $(i + 1) }
        asks = substr(from[1], 5)
        if (n == 2 && from[2] == server && asks == substr(to[2], 5) && !index(own, " " asks " ")) found = 1
    } END { exit !found }' /proc/net/nf_conntrack
}
follow() {  # follow OLD NEW: AdGuard has moved, so every setting with its address changes
    old=$1 new=$2
    if [ -z "$old" ] || [ "$old" = "$new" ]; then return 0; fi
    for option in $(uci show firewall | sed -n "s/^\(.*\.dest_ip\)='$old'\$/\1/p"); do
        put "$option=$new"
    done
    case " $(uci -q get "dhcp.@dnsmasq[0].server" || true) " in  # the router's own lookups
    *" $old "*)
        uci -P "$staged" del_list "dhcp.@dnsmasq[0].server=$old"
        uci -P "$staged" add_list "dhcp.@dnsmasq[0].server=$new"
        ;;
    esac
    case " $(uci -q get dhcp.lan.dhcp_option || true) " in  # the server that devices are told
    *" 6,$old "*)
        uci -P "$staged" del_list "dhcp.lan.dhcp_option=6,$old"
        uci -P "$staged" add_list "dhcp.lan.dhcp_option=6,$new"
        ;;
    esac
}
restart_services() {  # a firewall that cannot read its settings would block everything
    if ! readable firewall || ! fw4 check >/dev/null 2>&1 || ! service firewall restart >/dev/null 2>&1; then
        broken="The firewall settings have a mistake, so the firewall was not restarted. Do NOT restart the router: it would have no internet. Restore your backup first, on System > Backup / Flash Firmware."
        echo "$broken" >&2
    fi
    service dnsmasq restart || true
    service odhcpd restart || true
}

readable() {
    uci show "$1" >/dev/null 2>&1
}

without_keep() {  # without_keep DIR: its firewall settings, but not the two that need the route back
    uci -c "$1" export firewall | awk "/^config / { skip = /'keepadguard'|'keepapp'/ } !skip"
}

waiting() {  # the session of the change that waits for confirm, if any
    cat "$unconfirmed/session" 2>/dev/null || true
}
guard() {  # The router's own copy is in memory, and is gone after a power cut or a restart of rpcd.
    rm -rf "$unconfirmed.new"
    mkdir "$unconfirmed.new"
    cp /etc/config/firewall /etc/config/dhcp "$unconfirmed.new/"
    echo "$session" >"$unconfirmed.new/session"
    cat >"$at_boot" <<END
#!/bin/sh /etc/rc.common
# Made by apply.sh, and gone once its change is confirmed or undone.
START=11
start() {
    if [ -d $unconfirmed ]; then
        for name in firewall dhcp; do
            if [ -e $unconfirmed/\$name ]; then mv $unconfirmed/\$name /etc/config/\$name || return; fi
        done
        sync
        echo "apply.sh: the change was never confirmed: the old settings are back" >/dev/kmsg
    fi
    rm -rf $unconfirmed
    $at_boot disable
    rm -f $at_boot
}
END
    chmod +x "$at_boot"
    "$at_boot" enable
    (  # By then it is confirmed or undone, if nothing stopped the router's own timer.
        trap '' HUP
        sleep $((seconds + 10))
        lock
        [ "$(waiting)" = "$session" ] || exit 0
        put_back  # also if the files are back already: what runs may still be the new settings
        unguard  # later changes must not be lost at a restart
    ) </dev/null >/dev/null 2>&1 9>&- &
    sync
    mv "$unconfirmed.new" "$unconfirmed"  # last, so that it is whole and will be cleared
    sync
}
put_back() {  # the settings from before the change that waits. A move works with full storage too.
    for name in firewall dhcp; do  # one is gone if this was cut short before
        if [ -e "$unconfirmed/$name" ]; then mv "$unconfirmed/$name" "/etc/config/$name" || fail "$cannot_save"; fi
    done
    sync
    restart_services
}
unguard() {
    if [ -d "$unconfirmed" ]; then  # at once, so that no half of it stays
        rm -rf "$unconfirmed.new"
        mv "$unconfirmed" "$unconfirmed.new"
        sync
    fi
    if [ -e "$at_boot" ]; then "$at_boot" disable; fi
    rm -rf "$at_boot" "$unconfirmed.new"
    sync
}
lock() {  # one at a time, also with the part that waits in the background
    exec 9>/tmp/apply.lock
    flock -n 9 || {
        echo "Waiting for another apply.sh to end. If this stays, close its window."
        flock 9
    }
}

lock
case "${1:-}" in
confirm)
    session=$(waiting)
    [ -n "$session" ] || fail "There is nothing to confirm. A change that was not confirmed in time is undone."
    comes_back="The old settings come back within a minute"
    if ! [ -e "$unconfirmed/firewall" ] || ! [ -e "$unconfirmed/dhcp" ]; then
        fail "NOT confirmed: the old settings are being put back. Run: sh apply.sh undo"
    fi
    if cmp -s "$unconfirmed/firewall" /etc/config/firewall && cmp -s "$unconfirmed/dhcp" /etc/config/dhcp; then
        fail "NOT confirmed: too late. The old settings are back."
    fi
    fw4 check >/dev/null 2>&1 || fail "NOT confirmed: the firewall settings have a mistake. $comes_back."
    lan=$(uci get network.lan.ipaddr)
    for name in keepadguard keepapp; do
        ip=$(uci -q get "firewall.$name.dest_ip") || fail "NOT confirmed: too late. $comes_back, if they are not back already."
        # From here on this needs the route on the other side, as the devices do.
        answers "$ip" "${lan%/*}" ||
            fail "NOT confirmed: $ip has no way back to the children's network. $comes_back. Then add the route there."
    done
    ip=$(uci get firewall.keepadguard.dest_ip)
    device_got_answer "$ip" ||
        fail "NOT confirmed yet: no device has had an answer from AdGuard at $ip. Open a new site on a device and run confirm again. $comes_back unless it is confirmed."
    ubus call uci confirm "{\"ubus_rpc_session\":\"$session\"}" >/dev/null 2>&1 ||
        fail "NOT confirmed: too late. $comes_back, if they are not back already."
    unguard
    echo "confirmed: the new settings stay"
    exit 0
    ;;
undo)
    trap '' HUP INT TERM  # half of it can leave the router without a firewall, and so without internet
    echo "undoing; this takes a few seconds"
    broken="" new=/tmp/apply-undo
    if [ -z "$(waiting)" ] && ! readable firewall; then
        fail "The firewall settings have a mistake, so nothing was changed. Do NOT restart the router: it would have no internet. Restore your backup first, on System > Backup / Flash Firmware. The mistake: $(uci show firewall 2>&1 | tail -n 1)"
    fi
    # Changes that uci has not saved would be gone after a restart.
    rm -rf "$new" /tmp/.uci/firewall /tmp/.uci/dhcp
    if [ -z "$(waiting)" ]; then
        want=$(without_keep /etc/config)
        # uci does not say when it could not write, so look at what it wrote.
        if ! mkdir "$new" || ! cp /etc/config/firewall "$new/" ||
            ! { uci -q -c "$new" delete firewall.keepadguard || true; } ||
            ! { uci -q -c "$new" delete firewall.keepapp || true; } ||
            ! uci -c "$new" commit firewall || [ "$(uci -c "$new" export firewall)" != "$want" ] ||
            ! cp "$new/firewall" /etc/firewall.new || ! cmp -s "$new/firewall" /etc/firewall.new; then
            rm -rf /etc/firewall.new "$new" /tmp/.uci/firewall
            fail "$cannot_save"
        fi
        sync
    fi
    # A change that waits in the web interface would be undone after this, and bring
    # back what is taken out here. A restart of rpcd ends the wait.
    service rpcd restart >/dev/null 2>&1 || true
    if [ -n "$(waiting)" ]; then
        put_back
        unguard
        said="undone: the settings from before the last change are back."
        if uci -q get firewall.keepadguard >/dev/null; then
            said="$said They show AdGuard the devices too. If the devices still cannot open sites, run undo once more."
        fi
    else
        if uci -q get firewall.keepadguard >/dev/null || uci -q get firewall.keepapp >/dev/null; then
            said="undone: AdGuard sees one device again, this router. No profile in the app has any effect: AdGuard's own pages apply to every device."
        else  # one that was cut short may have left the old settings running
            said="There is nothing to undo. The firewall and DNS were started again."
        fi
        mv /etc/firewall.new /etc/config/firewall
        sync
        restart_services
    fi
    [ -z "$broken" ] || exit 1
    echo "$said"
    [ "$(uci -q get "firewall.@redirect[0].src_dport")" = 53 ] || exit 0  # not the one for AdGuard
    ip=$(uci -q get "firewall.@redirect[0].dest_ip") || ip=$(uci -q get "dhcp.@dnsmasq[0].server") || exit 0
    for ip in $ip; do
        answers_dns "$ip" ||
            echo "But AdGuard does not answer at $ip, so the devices cannot open sites. Start it. If it has another address now, give it this one back, or run: sh apply.sh ADGUARD_IP APP_IP CHILDREN_NET" >&2
    done
    exit 0
    ;;
esac

[ $# -eq 3 ] || fail "usage: sh apply.sh ADGUARD_IP APP_IP CHILDREN_NET | confirm | undo"
adguard=$1 app=$2 children=$3
for ip in "$adguard" "$app"; do
    is_address "$ip" || fail "$ip is not an IP address"
    answers "$ip" || fail "$ip does not answer, so nothing was changed"
done
size=${children#*/}
if ! is_address "${children%/*}" || [ "$size" = "$children" ] || ! [ "$size" -ge 8 ] 2>/dev/null || [ "$size" -gt 30 ]; then
    fail "$children is not a network such as 192.168.20.0/24"
fi
lan=$(uci get network.lan.ipaddr)
[ "$(ipcalc.sh "${lan%/*}/$size" | sed -n 's/^NETWORK=//p')" = "${children%/*}" ] ||
    fail "$children is not the network of this router's devices; its own address there is $lan"
answers_dns "$adguard" || fail "$adguard does not answer DNS, so nothing was changed"
# The app writes its own address into AdGuard, under this name. So this is AdGuard, and that the app.
nslookup -type=a "$setup" "$adguard" 2>/dev/null | grep -qx "Address: $app" ||
    fail "$adguard does not say that $setup is at $app, so nothing was changed. Is the first AdGuard's address and the second the app's, is the app running, and is AdGuard protection on?"

forward="firewall.@redirect[0]"
if [ "$(uci -q get "$forward.src_dport")" != 53 ] || [ "$(uci -q get "$forward.src")" != lan ] || [ "$(uci -q get "$forward.family")" = ipv6 ]; then
    fail "The first port forward does not catch IPv4 port 53 from the lan zone, so nothing was changed. Add it, at the top: Network > Firewall > Port Forwards, see router/README.md."
fi
[ -z "$(waiting)" ] || fail "The last change still waits. Run: sh apply.sh confirm. Or wait a minute until it is undone, and start again."
[ -z "$(uci changes)" ] || fail "There are unsaved changes; save or revert them first."
# A firmware upgrade keeps only what is in this list.
grep -qxF /root/apply.sh /etc/sysupgrade.conf 2>/dev/null || echo /root/apply.sh >>/etc/sysupgrade.conf

session=$(ubus call session create '{"timeout":600}' | jsonfilter -e '@.ubus_rpc_session')
call session grant '"scope":"uci","objects":[["*","read"],["*","write"]]'
staged=/var/run/rpcd/uci-$session
mkdir -p "$staged"

put() {
    uci -P "$staged" set "$1"
}

# If AdGuard has moved: also your own rules for its address, Network > DHCP and DNS >
# Forwards, and Network > Interfaces > lan > DHCP Server > Advanced Settings. Lookups
# go to the forward's address, or without one to the router, which asks its own server.
was=$(uci -q get "$forward.dest_ip") || was=$(uci -q get "dhcp.@dnsmasq[0].server") || was=
follow "${was%% *}" "$adguard"

# Network > Firewall > Port Forwards: IPv4 DNS goes to AdGuard, wherever it was sent.
put "$forward.enabled=1"
put "$forward.family=ipv4"
put "$forward.proto=tcp udp"
put "$forward.dest=wan"
put "$forward.dest_ip=$adguard"
put "$forward.dest_port=53"
put "$forward.reflection=0"

# Network > Firewall > Traffic Rules: no other way to look names up. AdGuard could
# not tell which device asks over IPv6. A refused device uses IPv4 at once.
put "firewall.dns6=redirect"
put "firewall.dns6.enabled=1"
put "firewall.dns6.name=Intercept-DNS-IPv6"
put "firewall.dns6.target=DNAT"
put "firewall.dns6.family=ipv6"
put "firewall.dns6.proto=tcp udp"
put "firewall.dns6.src=lan"
put "firewall.dns6.src_dport=53"
refuse() {  # refuse SECTION NAME PORT
    put "firewall.$1=rule"
    put "firewall.$1.enabled=1"
    put "firewall.$1.name=$2"
    put "firewall.$1.src=lan"
    put "firewall.$1.proto=tcp udp"
    put "firewall.$1.dest_port=$3"
    put "firewall.$1.target=REJECT"
}
refuse refuse6 Refuse-DNS-IPv6 53
put "firewall.refuse6.family=ipv6"
refuse dot_fwd Deny-DoT 853
put "firewall.dot_fwd.dest=wan"

# Network > Firewall > NAT Rules: do not replace the device's address.
keep_address() {  # keep_address SECTION NAME DESTINATION
    put "firewall.$1=nat"
    put "firewall.$1.enabled=1"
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

if [ -z "$(uci -P "$staged" changes)" ]; then
    echo "The router already has these settings, so nothing was changed."
    exit 0
fi
guard
if ! call uci apply "\"rollback\":true,\"timeout\":$seconds"; then
    unguard
    fail "The router did not take the change. If one was just made, wait a minute."
fi
sync
echo "applied; undone in $seconds seconds unless you run: sh apply.sh confirm"
echo "First open a new site on a device behind this router."
