#!/bin/sh
# shellcheck shell=dash disable=SC1091,SC2154,SC3045  # OpenWrt's own shell and functions
# Install the app on the OpenWrt router that has AdGuard Home, or update it to the
# newest version. As root, on the router:
#
#   sh -c "$(wget -qO- https://raw.githubusercontent.com/faisal-shah/parental-controls/main/app/install.sh)"
#
# The first time it asks for AdGuard's login and a password for the app, and keeps
# them in /etc/config/modes. It can be run again at any time.
set -e

fail() {
	echo "$*" >&2
	exit 1
}
ask() { # ask NAME QUESTION: into $NAME, not shown
	printf '%s: ' "$2"
	IFS= read -rs "$1"
	echo
}

[ "$(id -u)" = 0 ] || fail "Run this as root."
command -v apk >/dev/null || fail "This needs OpenWrt 25.12 or later."
source=https://raw.githubusercontent.com/$(uci -q get modes.main.repository || echo faisal-shah/parental-controls)/$(uci -q get modes.main.branch || echo main)

echo "Installing Python."
apk add --quiet python3-light python3-codecs python3-email python3-urllib

if ! uci -q get modes.main.password >/dev/null; then
	printf "AdGuard's user name: "
	IFS= read -r user
	ask adguard "AdGuard's password"
	ask password "A password for the app, at least 6 characters"
	(umask 077 && : >>/etc/config/modes)
	uci set modes.main=modes
	uci set modes.main.adguard_user="$user"
	uci set modes.main.adguard_password="$adguard"
	uci set modes.main.password="$password"
	uci commit modes
	new_password=1
fi
chmod 600 /etc/config/modes

# The app has no rights of its own. It may only tell the updater that it left a request.
. /lib/functions.sh
group_exists modes || group_add_next modes >/dev/null
user_exists modes || user_add modes "" "$(sed -n 's/^modes:[^:]*:\([0-9]*\):.*/\1/p' /etc/group)"
mkdir -p /opt/modes/state
chown modes:modes /opt/modes/state
chmod 700 /opt/modes/state
echo '{"user": "modes", "access": {"service": {"methods": ["event"]}}}' >/usr/share/acl.d/modes.json
killall -HUP ubusd

# What a new OpenWrt version keeps
for kept in /opt/modes/ /etc/init.d/modes /etc/init.d/modes-update /etc/rc.d/S95modes /etc/rc.d/S96modes-update /usr/share/acl.d/modes.json; do
	grep -qxF "$kept" /etc/sysupgrade.conf || echo "$kept" >>/etc/sysupgrade.conf
done

updater=$(mktemp)
trap 'rm -f "$updater"' EXIT
wget -qO "$updater" "$source/app/updater.py" || fail "GitHub did not give the updater. Is the internet working?"
python3 -B "$updater" newest
[ -z "$new_password" ] || /etc/init.d/modes password >/dev/null # not one from an earlier installation
/etc/init.d/modes-update start # from now on it waits for the app's requests
. /lib/functions/network.sh
network_get_ipaddr address "$(uci -q get modes.main.network || echo lan)"
echo "Open http://$address:$(uci -q get modes.main.port || echo 8080) and log in. The app's clock, which schedules follow, says $(date '+%H:%M %Z')."
