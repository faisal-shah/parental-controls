#!/usr/bin/env bash
# Install the app as a service on this machine. Run it again after each git pull.
#
#   app/install.sh     as root, on Debian 12 or later
#
# The settings of this machine are in /etc/modes.env. The first run creates it.
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
settings=/etc/modes.env

fail() {
    echo "$*" >&2
    exit 1
}

[[ $EUID -eq 0 ]] || fail "Run this as root."
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || fail "Python 3.11 or later is needed."

if [[ ! -e $settings ]]; then
    install -m 600 -- "$repo/app/modes.env.example" "$settings"
    echo "Fill in $settings, then run this again."
    exit 0
fi

# Look at the profiles before touching the app that is running.
PROFILES=$(sed -n 's/^PROFILES=//p' "$settings") python3 -B "$repo/app/server.py" check ||
    fail "Nothing was changed; the app keeps running as before."

for unit in modes.service modes-update.{service,path,timer}; do
    sed "s|@REPO@|$repo|" "$repo/app/$unit" >"/etc/systemd/system/$unit"
done
systemctl daemon-reload
systemctl enable --quiet modes modes-update.path modes-update.timer
systemctl restart modes

run() {
    systemctl show --value --property=InvocationID modes
}
log() {
    journalctl --quiet --output=cat "_SYSTEMD_INVOCATION_ID=$1"
}
for _ in {1..10}; do
    sleep 1
    started=$(run)
    if log "$started" | grep -q '^listening on'; then
        sleep 2 # long enough for a first word with AdGuard, or to fall over
        if [[ $(run) != "$started" ]] || ! systemctl --quiet is-active modes; then
            break
        fi
        log "$started"
        python3 -B "$repo/app/update.py" record || echo "Updating from the app will not work."
        systemctl restart modes-update.path modes-update.timer
        echo "The app is running. Its clock, which schedules follow, says $(date '+%H:%M %Z')."
        exit 0
    fi
done
journalctl --quiet --output=cat --lines=1 _SYSTEMD_UNIT=modes.service >&2
fail "The app did not start. Correct the above, then run this again."
