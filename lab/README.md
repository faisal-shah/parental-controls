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

The network must let DNS over HTTPS through: the test AdGuard needs it. Behind the router
that this repo sets up it is blocked, and the tests say "test AdGuard did not start".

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
| `./app_test.py --shots DIR` | Runs the app against the test AdGuard: pairing, switching, timers, schedules, the internet with a stand-in for nft (`fake_nft.py`), failures, profiles and services made in the app, its history, built-in ones it has never seen, and its pages in a browser. `HNW_AGH=VERSION:SHA256` with a fresh `HNW_STATE` tests another AdGuard |
| `./outside_test.py` | Takes the internet away in each way that `outside.py` can tell apart, and reads what it says |
| `./radio_test.py` | Checks the suggested Wi-Fi channel in made-up rooms, and joining another Wi-Fi on a made-up router (`fake_air.py`), with the power cut at every step |
| `./signs_test.py` | Gives `signs.py` cables that fail and air that is full, and others that must not worry anybody |
| `./fault_test.py [SEED]` | Breaks every action at each of its calls to AdGuard and the firewall and each save, with and without a restart, and runs schedules through random days, a clock that is wrong and full storage |
| `./walk_test.py [SEED] [STEPS]` | Taps through the pages in any order, with answers lost and changes from another phone, and compares what they show with what the app has |
| `./update_test.py` | Runs the updater against a made-up router and GitHub: updates, going back, versions that do not start, full storage, and a power cut at every step |
| `./recorder_test.py --shots DIR --adguard` | Runs the recorder's extension in Chromium on made-up sites, sorts its file and those of phones, and compares `sort.py`'s reading of the ad list with AdGuard's |

Exit status is 0 when everything passed.

## On a router

What only a real router can show: the services, the installation, and that each device
reaches AdGuard with its own address. Push a branch and make a pre-release of it, which no
other router is offered:

```sh
gh release create app-NUMBER --prerelease --target "$(git rev-parse HEAD)" --title "What is new" --notes ""
```

On the router, ask for those, and install it from the app's page or with the branch's `install.sh`:

```sh
touch /etc/config/adguard-profiles; uci set adguard-profiles.main=settings; uci set adguard-profiles.main.previews=1; uci commit adguard-profiles
BRANCH=NAME sh -c "$(wget -qO- https://raw.githubusercontent.com/faisal-shah/parental-controls/NAME/app/install.sh)"
```

Then look at each of these, and take `previews` out again at the end:

| | |
|---|---|
| `service adguard-profiles check` | names the profiles |
| `logread -e python3` | no errors |
| The app, *Version* | lists what is newer; installs it; goes back |
| A version whose `server.py` ends at once | is not kept: the one before runs again |
| *Router*, *Find the best channel*, and then another channel | `iw dev` shows it, and devices come back |
| `reboot` | the app, AdGuard and the names come back by themselves, and `date` is right within a minute |
| AdGuard's query log | shows each device's own address |
| A device on another profile | opens and blocks what the profile says, also with 8.8.8.8 as its DNS server |
| `grep -E 'CapEff\|NoNew' /proc/$(pgrep -f app/server.py)/status`, of `python3` | `0000000000001000` and `1`: the firewall and nothing else |
| A device's internet off, on it a running download and a page of the router | the download ends, the page opens; `nft list table inet adguard_profiles` has its MAC address |
| `service adguard-profiles stop` | that table is gone, and the device has the internet |
| A download on a device, its *Activity* | the same amount, within a few percent, and AdGuard's lookups |
| `service adguard-profiles remove`, then the installation | AdGuard is as before the app; then the devices are back |

## Sites that need a login

`run.py iew` reads `IEW_USER` and `IEW_PASS` from the environment. Results hold
URLs without query strings; check them for tokens in paths before keeping them.

## Adding a site

Write `sites/NAME.py` with:

- `CHECKS`: dict of name to `check(session)`, returning a short description or
  raising. Write `../sites/NAME/CHECKLIST.md` first and match it.
- `discover(session)` returning page URLs, and `visit(session, url)`, for
  `crawl.py`.

Then: record with `--open`, or by hand with [the recorder](../recorder/README.md); run with the main domain only to see the checks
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
