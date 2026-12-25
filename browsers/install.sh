#!/usr/bin/env bash
# Install the browser policies for every account on this computer.
# Needs root. Open browsers pick the policies up after a restart.
#
#   sudo ./install.sh
#
# DESTDIR=/some/dir installs under that directory instead, to look at the result.
set -euo pipefail

here=$(dirname -- "$(readlink -f -- "$0")")
dest=${DESTDIR:-}

if [[ -z $dest && $EUID -ne 0 ]]; then
    echo "Run this with sudo: the policies go into /etc." >&2
    exit 1
fi

put() {
    install -D -m 644 -- "$here/$1" "$dest$2"
    echo "installed $dest$2"
}

put firefox-policies.json /etc/firefox/policies/policies.json
put chrome-policies.json /etc/opt/chrome/policies/managed/policies.json
