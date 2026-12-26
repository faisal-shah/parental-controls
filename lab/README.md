# Whitelist lab

Tests a domain list against a website without touching this computer's network
settings, its browsers or the AdGuard it uses. Needs no root.

```mermaid
flowchart LR
    subgraph sandbox["bwrap namespace: loopback only"]
        B[Chromium, temporary profile] --> F["socat 127.0.0.1:3128"]
    end
    F -->|unix socket, the only way out| P[logging proxy]
    P -->|DNS| A["test AdGuard Home on 127.0.0.1<br/>home-like filtering + list under test"]
    A -->|DNS over HTTPS| C[Cloudflare 1.1.1.3]
    P -->|TCP| I[internet]
```

- The proxy tunnels without decrypting TLS. It refuses IP addresses and
  non-public addresses, so the browser cannot reach the LAN or this computer.
- The test AdGuard (0.107.79) has the ad filter, safe search, parental and safe
  browsing settings on, and Reddit blocked.
- Each run gets a new AdGuard, proxy and browser profile. State lives in
  `$XDG_RUNTIME_DIR/hnw-lab` (override: `HNW_STATE`).

## Requirements

`bwrap`, `socat`, `Xvfb`, `setpriv`, `uv`, and a Playwright Chromium
(`uvx playwright install chromium`). The first run downloads AdGuard Home
(checksum pinned) and the ad filter.

## Commands

| Command | Does |
|---|---|
| `./leaktest.py` | Proves the isolation and that this computer's settings are unchanged |
| `./rule_forms.py` | Compares whitelist rule forms against a fake upstream |
| `./run.py khanacademy --open` | Runs the checklist with no whitelist |
| `./run.py khanacademy --domains ../sites/khanacademy/domains.txt --repeat 5` | Runs it under a list |
| `./run.py khanacademy --allow khanacademy.org,kastatic.org` | Same, list given inline |
| `./crawl.py khanacademy --discover ../sites/khanacademy/pages.txt` | Chooses content pages |
| `./crawl.py khanacademy --pages ../sites/khanacademy/pages.txt --domains ../sites/khanacademy/domains.txt --save out.json` | Visits them all |
| `./scan_programming.py --save out.json` | Lists what Khan Academy's programming lessons load from outside |
| `./resolve.py --domains FILE NAME...` | Shows what a list does to specific names |
| `./youtube_probe.py --page URL --allow DOMAINS` | Tests whether an embedded YouTube video plays |
| `./app_test.py --shots DIR` | Runs the app against the test AdGuard: pairing, switching, timers, schedules, failures, profiles it has never seen, and its pages in a browser. `HNW_AGH=VERSION:SHA256` with a fresh `HNW_STATE` tests another AdGuard |
| `./fault_test.py [SEED]` | Breaks every action at each of its calls to AdGuard and each save, with and without a restart, and runs schedules through random days |
| `./install_test.py IMAGE` | Installs the app on a virtual [Debian 12](https://cloud.debian.org/images/cloud/bookworm/latest/), then updates it, goes back, and gives it releases that do not start, cuts the power halfway through one, and takes it out; needs KVM and `genisoimage` |
| `./proxmox_test.py IMAGE` | Installs Proxmox VE 8, with its own kernel, on the same image and runs `proxmox/create.sh` there, with AdGuard Home in another container; needs 2 GB of memory |
| `./devices.py IMAGE [SEED]` | Runs the router settings, AdGuard and the app together on a network of virtual machines (`vmnet.py`), then `apply.sh` in random orders, stopped after each of its lines, and on a router with full storage or damaged settings; needs KVM and an [OpenWrt image](https://downloads.openwrt.org/releases/24.10.0/targets/x86/64/) |

Exit status is 0 when everything passed.

The router usually loads new firewall rules within 3 seconds. Twice in one day a
run of `devices.py` found them not loaded after about 9, and 79 tries made to see
why did not repeat it. `confirm` refuses in that case, and the old settings come
back. When it happens again, the error shows the router's log.

## Sites that need a login

`run.py iew` reads `IEW_USER` and `IEW_PASS` from the environment. Results hold
URLs without query strings; check them for tokens in paths before keeping them.

## Adding a site

Write `sites/NAME.py` with:

- `CHECKS`: dict of name to `check(session)`, returning a short description or
  raising. Write `../sites/NAME/CHECKLIST.md` first and match it.
- `discover(session)` returning page URLs, and `visit(session, url)`, for
  `crawl.py`.

Then: record with `--open`; run with the main domain only to see the checks
fail; try the hosts the site owns or plainly needs; bisect the rest if that
fails; try dropping every entry that opens other sites; repeat the final list.

A passing crawl is not enough on its own. Also read the hosts it reports as
refused and look at the pages that asked for them: a blank embedded frame does
not fail a page, and a host requested only by content that failed to load does
not show up until the first block is lifted.

## Sandbox notes

- A namespace with only loopback makes Chromium report itself offline.
  `harness.py` overrides that through DevTools network emulation.
- AppArmor denies `CAP_NET_ADMIN` inside `bwrap`, so no dummy interface.
- Xvfb must use Mesa (`sandbox.sh`); the NVIDIA driver crashes without its
  device nodes.
- Chromium runs without its own sandbox; `bwrap` is the containment.
- If a site shows a bot challenge, do not work around it. A person passes it
  in a visible window.
