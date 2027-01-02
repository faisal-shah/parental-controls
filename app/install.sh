#!/bin/sh
# shellcheck shell=dash disable=SC1091,SC2154,SC3045  # OpenWrt's own shell and functions
# Install the app on the OpenWrt router that has AdGuard Home, or update it to the
# newest version. As root, on the router:
#
#   sh -c "$(wget -qO- https://raw.githubusercontent.com/faisal-shah/parental-controls/main/app/install.sh)"
#
# The first time it asks for a PIN for the app. It can be run again at any time.
set -e

fail() {
	echo "$*" >&2
	exit 1
}

[ "$(id -u)" = 0 ] || fail "Run this as root."
command -v apk >/dev/null || fail "This needs OpenWrt 25.12 or later."
source=https://raw.githubusercontent.com/$(uci -q get adguard-profiles.main.repository || echo faisal-shah/parental-controls)/${BRANCH:-main}

echo "Installing Python."
apk add --quiet procd-ujail python3-light python3-codecs python3-email python3-urllib python3-ctypes

uci -q get network.loopback.ipaddr | grep -qw 192.0.2.1 || fail "First give the router the address 192.0.2.1, as the README says under *AdGuard Home on the router*."
if ! uci -q get adguard-profiles.main.adguard_password >/dev/null; then
	(umask 077 && : >>/etc/config/adguard-profiles)
	uci set adguard-profiles.main=settings
	uci set adguard-profiles.main.adguard_user=adguard-profiles # a login of its own, so that nobody's password has to be readable here
	uci set adguard-profiles.main.adguard_password="$(hexdump -vn 24 -e '/1 "%02x"' /dev/urandom)"
	uci commit adguard-profiles
fi
while ! uci -q get adguard-profiles.main.password >/dev/null; do
	printf 'A PIN for the app, 6 digits: '
	IFS= read -r pin || fail "No PIN, so nothing is installed."
	case $pin in
	[0-9][0-9][0-9][0-9][0-9][0-9])
		uci set adguard-profiles.main.password="$pin"
		uci commit adguard-profiles
		new_pin=1
		;;
	*) echo "It needs 6 digits." ;;
	esac
done
chmod 600 /etc/config/adguard-profiles

# The app is a user without rights. It may tell the updater that it left a request, and
# adguard-profiles.init gives it the one to change the firewall.
. /lib/functions.sh
group_exists adguard-profiles || group_add_next adguard-profiles >/dev/null
user_exists adguard-profiles || user_add adguard-profiles "" "$(sed -n 's/^adguard-profiles:[^:]*:\([0-9]*\):.*/\1/p' /etc/group)"
mkdir -p /opt/adguard-profiles/state
chown adguard-profiles:adguard-profiles /opt/adguard-profiles/state
chmod 700 /opt/adguard-profiles/state
echo '{"user": "adguard-profiles", "access": {"service": {"methods": ["event"]}}}' >/usr/share/acl.d/adguard-profiles.json
killall -HUP ubusd

# What a new OpenWrt version keeps
for kept in /opt/adguard-profiles/ /etc/init.d/adguard-profiles /etc/init.d/adguard-profiles-router /etc/init.d/adguard-profiles-update /etc/rc.d/S94adguard-profiles-router /etc/rc.d/S95adguard-profiles /etc/rc.d/S96adguard-profiles-update /usr/share/acl.d/adguard-profiles.json; do
	grep -qxF "$kept" /etc/sysupgrade.conf || echo "$kept" >>/etc/sysupgrade.conf
done

updater=$(mktemp)
trap 'rm -f "$updater"' EXIT
wget -qO "$updater" "$source/app/updater.py" || fail "GitHub did not give the updater. Is the internet working?"
python3 -B "$updater" newest
python3 -B /opt/adguard-profiles/current/app/router.py adguard
[ -z "$new_pin" ] || /etc/init.d/adguard-profiles pin >/dev/null # not one from an earlier installation
for helper in adguard-profiles-router adguard-profiles-update; do # from now on they wait for the app's requests
	/etc/init.d/$helper start
done
. /lib/functions/network.sh
network_get_ipaddr address "$(uci -q get adguard-profiles.main.network || echo lan)"
echo "Open http://$address:$(uci -q get adguard-profiles.main.port || echo 8080) and log in. The app's clock, which schedules follow, says $(date '+%H:%M %Z')."
