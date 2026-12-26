#!/usr/bin/env bash
# Install the app as a service on this machine. Run it again after changing the
# settings, or after git pull to update by hand.
#
#   app/install.sh     as root, on Debian 12 or later
#
# The settings of this machine are in /etc/modes.env. The first run creates it.
# updater.py runs this too, from the folder of the version it installs.
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
settings=/etc/modes.env
# Longer than the app takes to repeat its regular work with AdGuard.
watch=${MODES_WATCH:-40}

fail() {
    echo "$*" >&2
    exit 1
}
unit() { # unit NAME: in one step, so that a power cut leaves no half file
    sed "s|@REPO@|$repo|" "$repo/app/$1" >"/etc/systemd/system/$1.new"
    sync "/etc/systemd/system/$1.new"
    mv "/etc/systemd/system/$1.new" "/etc/systemd/system/$1"
}
run() {
    systemctl show --value --property=InvocationID modes
}
log() {
    journalctl --quiet --output=cat "_SYSTEMD_INVOCATION_ID=$1"
}
runs() { # runs ID: still the same run, not one that systemd started again
    [[ $(run) == "$1" ]] && systemctl --quiet is-active modes
}

[[ $EUID -eq 0 ]] || fail "Run this as root."
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || fail "Python 3.11 or later is needed."
command -v git >/dev/null || fail "git is needed: apt install git"

if [[ ! -e $settings ]]; then
    install -m 600 -- "$repo/app/modes.env.example" "$settings"
    echo "Fill in $settings, then run this again."
    exit 0
fi

# From the clone, install a copy: git changes the clone, and the version that runs
# must stay as it is until the next one has proved itself. If that one does not run,
# the updater brings the one before back.
if [[ -e $repo/.git ]]; then
    exec python3 -B "$repo/app/updater.py" by_hand
fi

exec 9>/run/lock/modes-install
flock --timeout 300 9 || fail "Another installation is running."

# Look at the settings and profiles as the app would, before touching the one that runs.
systemd-run --quiet --pipe --wait --collect --property=DynamicUser=yes --property="EnvironmentFile=$settings" \
    python3 -B "$repo/app/server.py" check-settings ||
    {
        echo "Correct that and run this again. Nothing was changed; if the app was running, it still does." >&2
        exit 3 # tells updater.py that there is nothing to undo
    }

unit modes.service
systemctl daemon-reload
systemctl enable --quiet modes
systemctl reset-failed modes 2>/dev/null || true
systemctl restart modes

listening=
for _ in {1..10}; do
    sleep 1
    started=$(run)
    if log "$started" | grep -q '^listening on'; then
        listening=yes
        break
    fi
done
if [[ $listening ]]; then
    echo "The app has started. Watching it for $watch seconds."
    for ((i = 0; i < watch; i++)); do
        sleep 1
        runs "$started" || break
    done
fi
if [[ ! $listening ]] || ! runs "$started"; then
    # By unit, to include what systemd says when it cannot start the app at all.
    journalctl --quiet --output=cat --lines=12 --unit=modes.service >&2
    fail "The app did not start or did not keep running. AdGuard keeps the last profiles meanwhile."
fi
log "$started"

# Only now, so that until here the updater of the version before can undo this.
python3 -B "$repo/app/updater.py" record || fail "The updater of this version does not work."
for name in modes-update.{service,path,timer}; do
    unit "$name"
done
systemctl daemon-reload
systemctl enable --quiet modes-update.path modes-update.timer
systemctl restart modes-update.path modes-update.timer
echo "The app is running. Its clock, which schedules follow, says $(date '+%H:%M %Z')."
