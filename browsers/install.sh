#!/usr/bin/env bash
# Install the browser policies for every account on this computer.
# Open browsers pick the policies up after a restart.
#
#   sudo ./install.sh     on Linux
#   ./install.sh          on a Mac, then approve the profile in System Settings
#
# DESTDIR=/some/dir installs under that directory instead, to look at the result
# (Linux).
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
dest=${DESTDIR:-}

if [[ $(uname -s) == Darwin ]]; then
    open "$here/mac.mobileconfig"
    echo "Now open System Settings > General > Device Management, double-click"
    echo "\"Browser policies\" and choose Install. Then restart Chrome and Firefox."
    exit 0
fi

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
