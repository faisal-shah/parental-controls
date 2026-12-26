# parental-controls

Filtering for the children's devices on a home network: which sites open, per
device, switched from a phone.

It is built from parts that each do one job:

| Part | Job | In this repo |
|---|---|---|
| [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome) | Answers every name lookup, or blocks it. All filtering happens here | Settings below |
| Cloudflare for Families | The DNS service AdGuard asks. Blocks malware and adult sites again | Settings below |
| Profiles | Say what a device may open: Study, AdGuard and AdGuard off here, or your own | `profiles.json`, `sites/` |
| Modes, a small web app | Puts each device on a profile, by hand, by timer or by schedule, and gives AdGuard the rules | `app/` |
| OpenWrt router | Sends all DNS to AdGuard and lets it see which device asks | `router/` |
| Browser policies | Close the ways around it inside Chrome and Firefox | `browsers/` |
| Lab | Tests all of it without touching the real network | `lab/` |

## How it fits together

```mermaid
flowchart LR
    subgraph children["Children's network"]
        D[Devices]
        R["OpenWrt router<br/>router/"]
    end
    subgraph server["Server: one machine or two"]
        A["AdGuard Home"]
        M["Modes app<br/>app/"]
    end
    P[Parent's phone] -->|web page| M
    D -->|every DNS lookup| R
    R -->|"port 53, with the device's own address"| A
    R -->|"which MAC has which IP, every minute"| M
    G["profiles.json, sites/"] --> M
    M -->|"API: the profiles' rules, and which device is on which"| A
    A -->|what it lets through| C["Cloudflare for Families<br/>1.1.1.3"]
```

The app is not in the path of any traffic. If it stops, AdGuard keeps filtering
with the last settings. If AdGuard stops, nothing resolves: the children's network
has no other DNS.

## What it assumes

- An always-on machine runs AdGuard Home. The app runs on the same machine or
  another, in its own container for example. Both have fixed addresses.
- The children's devices are behind an OpenWrt router of their own, and the
  server is on the outside of it. With one router for everyone the route and the
  NAT rules are not needed; this has not been tested.
- AdGuard's administrator login is for parents. The app holds it, because
  AdGuard has no lesser one.
- A profile belongs to a device. People who share a device share it.
- The children do not administer the router, the server or their computers.

## What is yours and what is the repo's

The repo holds nothing about a particular network, so every installation can
follow it as it is.

| On your own machines only | Holds |
|---|---|
| `/etc/modes.env` | AdGuard's address and login, the router's address, the children's network, the app's password |
| `/var/lib/modes/` | Your devices, their profiles and schedules. The app writes it |
| `/var/lib/modes-update/` | The installed version and its files, and whether to update automatically |
| `PROFILES=` in `/etc/modes.env` | Optional: a `profiles.json` of your own, elsewhere |
| AdGuard and the router | Their settings, from the steps below |

## What happens to a lookup

```mermaid
flowchart TD
    Q["A device looks up a name"] --> C{"Which AdGuard client<br/>has this address?"}
    C -->|a device that is set up| M{Its profile}
    C -->|no device| E["'Everything else'"] --> M
    M -->|only some sites| S{"On its list?"}
    S -->|no| B[Blocked]
    S -->|yes| H
    M -->|house rules| H{"On a block list, a blocked<br/>service, adult or malware?"}
    H -->|yes| B
    H -->|no| F["Safe search names answered<br/>with their safe address"]
    M -->|no filter| U
    F --> U{"Cloudflare: malware<br/>or adult site?"}
    U -->|yes| B
    U -->|no| O[Opens]
```

The profiles in this repo:

| Profile | What opens |
|---|---|
| Study | Only the sites in `sites/`, and what devices need to check their connection and clock. AdGuard's lists still apply inside them |
| AdGuard | Everything except what AdGuard's own pages block. It has no list of its own, so what the children may not open is set in one place. The default for devices nobody has set up |
| AdGuard off | AdGuard's filters and its safe search, YouTube's included, are off for that device. Cloudflare still blocks adult and malware sites, and locks safe search on Google, Bing and DuckDuckGo |

*AdGuard protection* in the app is another thing: AdGuard's own main switch, for
every device at once.

To change them or write others, see [docs/profiles.md](docs/profiles.md).
Schedules and timers are described in [app/README.md](app/README.md), the design
and its alternatives in [docs/modes.md](docs/modes.md).

## Why each layer

| Layer | What gets past without it |
|---|---|
| AdGuard Home | Everything |
| Router sends port 53 to AdGuard | A device with its own DNS setting, such as 8.8.8.8 |
| Browser policies, DNS over HTTPS off | A browser that does its lookups inside HTTPS |
| Cloudflare for Families | Adult and malware sites AdGuard's lists miss, and all of them in AdGuard off |
| Safe search in AdGuard | Explicit results from a search engine that is itself allowed |
| No private or guest browsing, history kept | Browsing that leaves no trace on the computer |

What still gets through: a VPN; an app that connects to a fixed IP address; an
app with its own DNS over HTTPS server (OpenWrt's banIP can block
[a list of those](https://github.com/dibdot/DoH-IP-blocklists)); mobile data.

## Setting it up

In this order. Each step works on its own, and a later one can be left out.

### 1. AdGuard Home

| Setting | Page | Value |
|---|---|---|
| Upstream DNS servers | Settings > DNS settings | [Cloudflare for Families](https://developers.cloudflare.com/1.1.1.1/setup/): `1.1.1.3`, `1.0.0.3`, `2606:4700:4700::1113`, `2606:4700:4700::1003` |
| Rate limit | Settings > DNS settings | `1000`. The default, 20 a second, counts a whole /24 network, and one page can need more |
| Safe search, parental control, safe browsing | Settings > General settings | On |
| Block lists | Filters > DNS blocklists | AdGuard DNS filter, and any others |
| Blocked services | Filters > Blocked services | What no child's device may open. The AdGuard and Study profiles follow it. Include *iCloud Private Relay*, which takes Safari's lookups past AdGuard |

The rules for the profiles are not among these: the app writes them.

Cloudflare is the second filter because it is independent: another company's
lists, applied in every profile. To check it, look up `nudity.testcategory.com`; it
answers `0.0.0.0`.

Safe search covers Google, Bing, DuckDuckGo, Ecosia, Pixabay, Yandex and
YouTube, not Brave Search, Yahoo or Startpage. AdGuard uses YouTube's
[Moderate](https://knowledge.workspace.google.com/admin/youtube/manage-your-organizations-youtube-settings)
restriction; Strict hides more, and both hide comments.

There is no hosts file here. One can also force safe search, by pointing
Google's names at Google's safe search address, but it covers one computer, only
the names written in it, and cannot follow a profile. AdGuard does the same for
every device.

### 2. The app

On Proxmox VE 8, in the shell of the Proxmox host:

```sh
bash -c "$(curl -fsSL https://raw.githubusercontent.com/faisal-shah/parental-controls/main/proxmox/create.sh)"
```

It asks for the addresses and logins, checks them, and makes an unprivileged
Debian 12 container with the app in it: 1 core, 512 MB of memory, 4 GB of disk. If
a step fails it removes that container again. It can also give AdGuard's container
the route that step 3 needs.

On any other Debian 12 or later machine, as root:

```sh
git clone https://github.com/faisal-shah/parental-controls /opt/parental-controls
/opt/parental-controls/app/install.sh    # creates /etc/modes.env; fill it in, then run again
```

[app/README.md](app/README.md) has the details. The app shows its version, and can
update itself, by hand or every night, and go back; `app/remove.sh` takes it out
again without a trace in AdGuard. Until step 3 no
profile has any effect: every device keeps AdGuard's own settings.

### 3. The router

[router/README.md](router/README.md) has the steps, and how to undo them. Test it
first with `lab/devices.py`.

### 4. The computers' browsers

```sh
sudo browsers/install.sh    # Linux
browsers/install.sh         # Mac; then approve it in System Settings
```

The policies apply to every account on the computer, parents included. Restart
the browsers; `chrome://policy` and `about:policies` show what is active.

- **Linux**: replaces an existing `policies.json` of either browser.
- **Mac**: opens `mac.mobileconfig`, a configuration profile. Approve it under
  General > Device Management, where it is also removed; removing it takes an
  administrator's password. `build-mac.py` makes it from the two JSON files. Not
  yet tried on a Mac.

| Purpose | Chrome | Firefox |
|---|---|---|
| No private browsing | [`IncognitoModeAvailability: 1`](https://chromeenterprise.google/policies/#IncognitoModeAvailability), `BrowserGuestModeEnabled: false` | [`DisablePrivateBrowsing`](https://firefox-admin-docs.mozilla.org/reference/policies/disableprivatebrowsing/) |
| No DNS over HTTPS | [`DnsOverHttpsMode: off`](https://chromeenterprise.google/policies/#DnsOverHttpsMode) | [`DNSOverHTTPS`](https://firefox-admin-docs.mozilla.org/reference/policies/dnsoverhttps/), off and locked |
| History cannot be deleted | [`AllowDeletingBrowserHistory: false`](https://chromeenterprise.google/policies/#AllowDeletingBrowserHistory) | No such policy exists |
| History cannot be switched off | | `places.history.enabled` locked on, `SanitizeOnShutdown: false`, `DisableForgetButton` |
| No second profile, which would have a history of its own | `BrowserAddPersonEnabled: false` | `BlockAboutProfiles`, `DisableProfileRefresh` |

In Firefox a user can still clear the history by hand, and in either browser can
delete the files it is kept in. AdGuard's query log is the record a child cannot
reach: names of sites, not pages, per device once step 3 is done.

Chromium, Edge and Brave read other folders and are not covered, nor are phones
and tablets. Safari is not either: Apple accepts its
[two matching settings](https://github.com/apple/device-management/blob/release/mdm/profiles/com.apple.applicationaccess.yaml),
`allowSafariPrivateBrowsing` and `allowSafariHistoryClearing`, only from a device
management service. AdGuard filters Safari like everything else.

## Working on it

`CLAUDE.md` has the rules for changes. The tests need no root and leave the
computer's own network settings alone; [lab/README.md](lab/README.md) says what
to install.

| Changed | Run |
|---|---|
| `app/` | `lab/app_test.py --shots DIR`, `lab/fault_test.py` |
| `app/install.sh`, `app/remove.sh`, `app/updater.py`, `app/modes*` | `lab/install_test.py IMAGE` |
| `proxmox/` | `lab/proxmox_test.py IMAGE` |
| `profiles.json` | `app/server.py check` |
| `router/`, or how the app talks to the router | `lab/devices.py IMAGE` |
| `browsers/*.json` | `browsers/build-mac.py` |
| `sites/` | `app/server.py check`, `lab/run.py SITE` |
| The rule's form, in `app/profiles.py` | `lab/rule_forms.py`, `lab/app_test.py` |
| The lab's isolation | `lab/leaktest.py` |
