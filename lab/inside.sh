#!/usr/bin/env bash
# Runs inside the sandbox: bridge 127.0.0.1:3128 to the proxy socket, start a
# private X server, then become the program. Descriptors 3 and 4 carry
# Playwright's control pipe and must reach the program only.
set -euo pipefail

socat TCP-LISTEN:3128,bind=127.0.0.1,reuseaddr,fork UNIX-CONNECT:/run/proxy.sock 3<&- 4>&- &
Xvfb :99 -screen 0 1366x900x24 -nolisten tcp >/dev/null 2>&1 3<&- 4>&- &

for _ in {1..200}; do
    [[ -S /tmp/.X11-unix/X99 ]] && (: </dev/tcp/127.0.0.1/3128) 2>/dev/null && break
    sleep 0.05
done

exec "$@"
