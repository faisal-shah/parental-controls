#!/usr/bin/env bash
# Run a program in a fresh set of namespaces whose only way out is the proxy
# socket. Used as Playwright's browser executable: arguments pass through.
#
#   HNW_SOCK    proxy Unix socket on the host
#   HNW_APP     host directory holding the program, mounted at /opt/app
#   HNW_PROGRAM program to run inside (default /opt/app/chrome)
set -euo pipefail

lab=$(dirname -- "$(readlink -f -- "$0")")

exec bwrap \
    --unshare-all \
    --die-with-parent \
    --ro-bind /usr /usr \
    --symlink usr/bin /bin \
    --symlink usr/sbin /sbin \
    --symlink usr/lib /lib \
    --symlink usr/lib64 /lib64 \
    --ro-bind /etc/fonts /etc/fonts \
    --ro-bind /etc/ssl /etc/ssl \
    --ro-bind /etc/alternatives /etc/alternatives \
    --ro-bind /etc/ld.so.cache /etc/ld.so.cache \
    --proc /proc \
    --dev /dev \
    --tmpfs /tmp \
    --tmpfs /run \
    --tmpfs /home \
    --ro-bind "${HNW_APP:?}" /opt/app \
    --ro-bind "$lab/inside.sh" /opt/inside.sh \
    --ro-bind "${HNW_SOCK:?}" /run/proxy.sock \
    --clearenv \
    --setenv PATH /usr/bin \
    --setenv HOME /tmp/home \
    --setenv LANG C.UTF-8 \
    --setenv DISPLAY :99 \
    --setenv __EGL_VENDOR_LIBRARY_FILENAMES /usr/share/glvnd/egl_vendor.d/50_mesa.json \
    --setenv __GLX_VENDOR_LIBRARY_NAME mesa \
    --setenv LIBGL_ALWAYS_SOFTWARE 1 \
    /usr/bin/bash /opt/inside.sh "${HNW_PROGRAM:-/opt/app/chrome}" "$@"
