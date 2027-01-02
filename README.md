# parental-controls

Filtering for the children's devices on a home network: which sites open, per
device, switched from a phone.

It is built from parts that each do one job:

| Part | Job | In this repo |
|---|---|---|
| [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome) | Answers every name lookup, or blocks it. All filtering happens here | Settings below |
| Cloudflare for Families | The DNS service AdGuard asks. Blocks malware and adult sites again | Settings below |
| Profiles | Say what a device may open: Study, AdGuard and AdGuard off here, and those you make in the app | `profiles.json`, `sites/` |
| Parental Controls, a small web app | Puts each device on a profile and switches its internet off and on, by hand, by timer or by schedule. Shows how much each device uses and what it looks up | `app/` |
| OpenWrt router | Runs both, and sends every DNS lookup to AdGuard | Settings below |
| Browser policies | Close the ways around it inside Chrome and Firefox | `browsers/` |
| Site Recorder | A Chrome extension and a script that find out which domains a site needs | `recorder/` |
| Lab | Tests all of it without touching the real network | `lab/` |

## How it fits together

```mermaid
flowchart LR
    D[Devices] -->|every DNS lookup| A
    P[Parent's phone] -->|web page| M
    subgraph router["OpenWrt router"]
        M["Parental Controls<br/>app/"] -->|"API: the profiles' rules, and which device is on which"| A["AdGuard Home"]
        L["DHCP leases and<br/>neighbour table"] -->|which device has which address| M
        M -->|which devices may use the internet| F["Firewall"]
        F -->|how much each used| M
        A -->|".lan names"| N[dnsmasq]
    end
    G["profiles.json, sites/"] --> M
    A -->|what it lets through| C["Cloudflare for Families<br/>1.1.1.3"]
```

The app is not in the path of any traffic. If it stops, AdGuard keeps filtering
with the last settings, and every device has the internet. If AdGuard stops, nothing resolves, until OpenWrt has
started it again.

## What it assumes

- A router with OpenWrt 25.12 or later, about 40 MB of free storage and 200 MB of
  free memory. Tested on a Linksys E8450.
- It filters the devices that get their internet from this router. It can stand
  behind another router; what is connected to that one is not filtered.
- AdGuard's administrator login is for parents. The app holds it, because
  AdGuard has no lesser one.
- A profile belongs to a device. People who share a device share it.
- The children do not administer the router or their computers.

## What is yours and what is the repo's

The repo holds nothing about a particular network, so every installation can
follow it as it is.

| On the router only | Holds |
|---|---|
| `/etc/config/adguard-profiles` | The app's own login to AdGuard, and optional settings |
| `/opt/adguard-profiles/password`, AdGuard's settings, `/etc/shadow` | The one password, as a bcrypt hash |
| `/opt/adguard-profiles/state/` | Your devices, their profiles and schedules, the profiles and services you made, and the history of changes. The app writes it |
| `/etc/adguardhome/`, `/opt/adguardhome/` | AdGuard's settings; its lists, history and statistics |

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
and its alternatives in [docs/design.md](docs/design.md).

## Why each layer

| Layer | What gets past without it |
|---|---|
| AdGuard Home | Everything |
| Router sends all of port 53 to AdGuard | A device with its own DNS setting, such as 8.8.8.8 |
| Browser policies, DNS over HTTPS off | A browser that does its lookups inside HTTPS |
| Cloudflare for Families | Adult and malware sites AdGuard's lists miss, and all of them in AdGuard off |
| Safe search in AdGuard | Explicit results from a search engine that is itself allowed |
| No private or guest browsing, history kept | Browsing that leaves no trace on the computer |

What still gets through: a VPN; an app that connects to a fixed IP address; an
app with its own DNS over HTTPS server (OpenWrt's banIP can block
[a list of those](https://github.com/dibdot/DoH-IP-blocklists)); mobile data.

## Setting it up

In this order. Make a backup first, on the router's page: System > Backup / Flash
Firmware, *Generate archive*. Restoring it there undoes everything.

The commands are for the router's shell, `ssh root@` and its address, which is
192.168.10.1 in these examples. The settings show in the router's web page too, except
`localuse`, `/etc/config/adguardhome` and the app's own. System > System > *Notes* there is a
good place to write down what you changed.

### 1. AdGuard Home on the router

```sh
apk update && apk add adguardhome
uci set adguardhome.config.work_dir=/opt/adguardhome    # the default is lost at each restart
uci commit adguardhome

uci add_list network.loopback.ipaddr=192.0.2.1/32       # for AdGuard: it stays the same when the
uci commit network                                      # network of the devices gets other addresses

uci set dhcp.@dnsmasq[0].port=54                        # dnsmasq keeps DHCP and .lan names
uci set dhcp.@dnsmasq[0].localuse=0                     # the router looks names up without AdGuard
uci add_list dhcp.lan.dhcp_option=6,192.0.2.1           # devices ask AdGuard
uci set dhcp.lan.leasetime=1h                           # one behind a switch does not notice other addresses
uci set dhcp.lan.dns_service=0                          # and not over IPv6
uci commit dhcp

uci set network.wan.peerdns=0                           # what the router itself asks
uci add_list network.wan.dns=1.1.1.3
uci add_list network.wan.dns=1.0.0.3
uci commit network

uci -q delete system.ntp.server                         # time servers by number: with localuse=0 the
uci add_list system.ntp.server=162.159.200.1            # time service cannot look names up, and the
uci add_list system.ntp.server=162.159.200.123          # schedules follow the router's clock
uci set system.service=service                          # start a service again however often it has
uci set system.service.respawn_retry=0                  # stopped: without AdGuard nothing resolves
uci commit system

uci set firewall.intercept_dns=redirect                 # a device with its own DNS setting
uci set firewall.intercept_dns.name=Intercept-DNS       # gets AdGuard all the same
uci set firewall.intercept_dns.target=DNAT
uci set firewall.intercept_dns.family=ipv4
uci set firewall.intercept_dns.src=lan
uci set firewall.intercept_dns.src_dport=53
uci set firewall.intercept_dns.dest_ip=192.0.2.1
uci set firewall.intercept_dns.dest_port=53
uci set firewall.intercept_dns6=redirect                # over IPv6 to this router, where nothing
uci set firewall.intercept_dns6.name=Intercept-DNS-IPv6 # answers
uci set firewall.intercept_dns6.target=DNAT
uci set firewall.intercept_dns6.family=ipv6
uci set firewall.intercept_dns6.src=lan
uci set firewall.intercept_dns6.src_dport=53
uci commit firewall
reboot
```

Then open `http://192.168.10.1:3000` and go through AdGuard's own setup: web page on
port 3000, DNS server on port 53 of **192.0.2.1 only**. On all addresses it would
also answer over IPv6, where neither AdGuard nor the app can tell the devices apart;
and dnsmasq has some of them. Then set:

| Setting | Page | Value |
|---|---|---|
| Upstream DNS servers | Settings > DNS settings | [Cloudflare for Families](https://developers.cloudflare.com/1.1.1.1/setup/): `1.1.1.3`, `1.0.0.3`, `2606:4700:4700::1113`, `2606:4700:4700::1003`, and `[/lan/]127.0.0.1:54` for the names of your own devices |
| Fallback DNS servers | Settings > DNS settings | [AdGuard's family servers](https://adguard-dns.io/en/public-dns.html), `94.140.14.15` and `94.140.15.16`: another company, for when Cloudflare does not answer. They block the same kinds of sites |
| Upstream timeout | Settings > DNS settings | `2` seconds. With the default of 10, a device has given up before AdGuard asks the fallback |
| Private reverse DNS servers | Settings > DNS settings | `127.0.0.1:54`, and *Enable reverse resolving of clients' IP addresses*: the query log then shows names |
| Query log | Settings > General settings | 7 days. A router has little storage, and a day of a busy household is about 1 MB there |
| Rate limit | Settings > DNS settings | `1000`. The default, 20 a second, counts a whole /24 network, and one page can need more |
| Safe search, parental control, safe browsing | Settings > General settings | On |
| Block lists | Filters > DNS blocklists | AdGuard DNS filter, and any others |
| Blocked services | Filters > Blocked services | What no child's device may open. The AdGuard and Study profiles follow it. Include *iCloud Private Relay*, which takes Safari's lookups past AdGuard |

The rules for the profiles are not among these: the app writes them.

If the router is behind another one, printers and the like on that one's network can be used, but
are not found by themselves: they announce themselves with mDNS, which stays within a network. This
passes it on, both ways:

```sh
apk add mdns-repeater
uci delete mdns_repeater.main.interface
uci add_list mdns_repeater.main.interface=br-lan        # the names of the devices, not of the networks
uci add_list mdns_repeater.main.interface=wan
uci commit mdns_repeater
service mdns-repeater restart
```

Avahi's reflector does not do: 0.9-rc5 garbles the NSEC records in what it passes on
([avahi#379](https://github.com/avahi/avahi/issues/379)), and Android
then drops the whole message.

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

```sh
sh -c "$(wget -qO- https://raw.githubusercontent.com/faisal-shah/parental-controls/main/app/install.sh)"
```

It asks for one password, for the app, AdGuard's pages and the router's own (user name `root`), and says where to open it:
port 8080 of the router's address. Save that page to the phone's home screen. Until a
device is set up there it follows AdGuard's own settings. [app/README.md](app/README.md)
has the details.

To reach AdGuard and the app from the network outside this router too, for example
from a phone on the main router's Wi-Fi, open them to that network only:

```sh
uci set firewall.adguard_pages=rule
uci set firewall.adguard_pages.name=Allow-WAN-AdGuard-Pages
uci set firewall.adguard_pages.family=ipv4
uci set firewall.adguard_pages.proto=tcp
uci set firewall.adguard_pages.src=wan
uci set firewall.adguard_pages.src_ip=192.168.20.0/24    # that network
uci set firewall.adguard_pages.dest_port='3000 8080'
uci set firewall.adguard_pages.target=ACCEPT
uci commit firewall && service firewall reload
```

## If no device can open anything

1. See whether a device on the main router can. If not, it is the internet
   connection, and nothing here helps.
2. On the router's page, `http://192.168.10.1`, open System > Startup and restart
   `adguardhome`. If that does not help, restart the router.
3. To do without AdGuard for now, open Network > Firewall > Port Forwards, edit
   `Intercept-DNS` and enter `1.1.1.3` as the internal IP address, internal zone `wan`.
   Save & Apply. The devices then have internet with only Cloudflare's filter. Empty
   both again to go back.

## A new OpenWrt version

Use System > Attended Sysupgrade on the router's page: it puts AdGuard and Python
into the new system. The settings of both programs, the app and its devices are kept.
AdGuard's history starts anew. After an upgrade by another way, run the `apk add` and
the app's installation again.

AdGuard is updated with the router's packages, on System > Software, not on its own
page.

## The computers' browsers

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
reach: names of sites, not pages, per device.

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
| `app/outside.py` | `lab/outside_test.py` |
| `app/signs.py` | `lab/signs_test.py` |
| `app/radio.py`, `app/wifi.py` | `lab/radio_test.py` |
| `app/` | `lab/app_test.py --shots DIR`, `lab/fault_test.py`, `lab/walk_test.py` |
| `app/updater.py` | `lab/update_test.py` |
| `app/install.sh`, `app/*.init` | On a router: [lab/README.md](lab/README.md#on-a-router) |
| `profiles.json` | `cd app && python3 -c 'import profiles; profiles.Profiles.load()'`, which says nothing if all is well |
| `browsers/*.json` | `browsers/build-mac.py` |
| `sites/` | The same, and `lab/run.py SITE` |
| `recorder/` | `lab/recorder_test.py --shots DIR --adguard` |
| The rule's form, in `app/profiles.py` | `lab/rule_forms.py`, `lab/app_test.py` |
| The lab's isolation | `lab/leaktest.py` |
