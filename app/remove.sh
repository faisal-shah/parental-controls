#!/usr/bin/env bash
# Take the app out: its clients and rules in AdGuard, and its services. Every
# device then follows AdGuard's own settings, as before the app.
#
#   app/remove.sh     as root
#
# The settings and the devices are kept, so app/install.sh brings everything back.
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
# The version that runs knows best what it put there.
running=$(sed -n 's|^ExecStart=.* \(/.*\)/app/server.py$|\1|p' /etc/systemd/system/modes.service 2>/dev/null || true)
[[ -z $running || ! -e $running/app/server.py ]] || repo=$running

[[ $EUID -eq 0 ]] || {
    echo "Run this as root." >&2
    exit 1
}
systemctl disable --now --quiet modes-update.timer modes-update.path modes 2>/dev/null || true
systemctl stop modes-update.service 2>/dev/null || true

if ! systemd-run --quiet --pipe --wait --collect --property=EnvironmentFile=/etc/modes.env \
    --setenv=STATE_DIRECTORY=/var/lib/modes python3 -B "$repo/app/server.py" remove; then
    echo "The app is stopped, but AdGuard still has its clients and rules. Run this again when AdGuard" >&2
    echo "answers, or delete them in AdGuard: Settings > Client settings, and Filters > Custom filtering rules." >&2
    exit 1
fi
rm -f /etc/systemd/system/modes.service /etc/systemd/system/modes-update.{service,path,timer} \
    /var/lib/modes-update/unfinished
systemctl daemon-reload
echo "Removed. Every device follows AdGuard's own settings. app/install.sh brings the app back."
