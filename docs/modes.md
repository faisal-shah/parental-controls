# A mode for each device

Researched and tested 2026-12-25. The profile app described here is not written.

| Mode | What opens |
|---|---|
| Study | Only the sites in `whitelist/` |
| Kid | Everything except the block lists and chosen services |
| Off | Everything the upstream DNS answers |

## Finding

AdGuard Home has no named profiles, in 0.107.79 or in 1.0.3. It has the parts:
rules can be limited to a device tag (`$ctag=`), and each device or group of
addresses can have its own blocked services, safe search, filtering switch and
upstream DNS. A mode is one tag plus those settings. `lab/profiles.py` tests
this: three devices in three modes at once, every switch correct, a few
milliseconds each, on both versions.

Limits:

- Public lists are on or off for the whole AdGuard. A list for one mode only
  needs a copy with `$ctag=` on every rule.
- A device's own blocked services replace the global ones; they do not add up.
- Changing a mode by hand means editing a device's tag and settings on the
  Clients page.

## Plan

Keep AdGuard. Add a small app next to it, for example in its own Proxmox
container: a page with each child and Study / Kid / Off buttons, optional timer,
behind a password. It calls AdGuard's API. If it stops, AdGuard keeps the last
mode.

```mermaid
flowchart LR
    P[Parent's phone] --> M[profile app]
    M -->|"API: change the device's tag, settings and address"| A[AdGuard Home]
    D[Children's devices] --> R[children's router] -->|each device's own address| A
    R -->|"list of MAC and IP addresses, every minute"| M
```

## Telling devices apart

The children's devices are behind a router of their own, and AdGuard is on the
outside of it. Addresses here are examples: AdGuard 192.168.10.2, app
192.168.10.3, the router's outside address 192.168.10.4, children's network
192.168.20.0/24. `lab/devices.py` tests all of this on virtual machines.

OpenWrt normally answers DNS itself and hides addresses on everything else, so
AdGuard and the app see every device as the router. MAC addresses never pass a
router. AdGuard matches MAC addresses only when it is the DHCP server, and
ignores the MAC or address that dnsmasq can add to a forwarded query (`add-mac`,
`add-subnet`).

What works, in this order:

1. AdGuard's and the app's machines get a route: `192.168.20.0/24 via
   192.168.10.4`. On its own it changes nothing. Without it, step 2 stops DNS.
2. `router/apply.sh` makes the router send port 53 on to AdGuard and stop hiding
   addresses on traffic to those two machines. Lookups sent elsewhere, such as
   to 8.8.8.8, still land in AdGuard. The router stops offering itself for DNS
   over IPv6; a device that uses it anyway shows up as the router and gets the
   strict default.
3. The router sends the app its list of MAC and IP addresses once a minute, with
   the line in `router/crontab`. The app has no router login. It accepts the
   list only from the router's address.

See `router/README.md` for where each setting is in the web interface.

Not tested: names ending in `.lan`, which only the router's dnsmasq knows.

## Pairing

The device opens `http://setup.home.arpa` (an AdGuard rewrite, open in every
mode) and enters the code shown on the parent's page. The switch sees the
device's IP address, finds its MAC address in the router's list, and the parent
names it. AdGuard then holds one client per child or device, with the MAC and current
IP addresses. The switch refreshes the addresses regularly.

- Unpaired devices match a `192.168.20.0/24` client with the strict default. An
  exact address wins over the range.
- A changed IP address or MAC address falls back to the strict default.
- iPhones and iPads keep one MAC address per network by default, but forgetting
  the network can change it
  ([Apple](https://support.apple.com/en-us/102509)). Android's stays until a
  factory reset by default
  ([Android](https://source.android.com/docs/core/connect/wifi-mac-randomization-behavior)).
- A mode belongs to a device, not a person. Accounts sharing a computer share
  its mode.
- A device that copies a paired device's MAC address gets that device's mode.
- Names a device looked up before a switch stay in its own cache until they
  expire.

## Blocking DNS over HTTPS

In study mode a DoH server's name does not resolve, so only apps that connect to
a fixed address get past AdGuard. OpenWrt's banIP can block a
[published list](https://github.com/dibdot/DoH-IP-blocklists) of DoH servers
that is refreshed several times a day. None of its 1,662 IPv4 addresses matched
the 282 addresses of 80 study-mode names on 2026-12-25. VPNs and unlisted
servers get through. The policies in `browsers/` switch DoH off in Chrome and
Firefox.

## Alternatives

| | Different rules per group | Only-listed-sites group | Against it |
|---|---|---|---|
| [Technitium](https://github.com/TechnitiumSoftware/DnsServer) | Yes, including lists | Yes, by its code: allowed names are checked before a block-all pattern | No service switches or safe search setting found |
| [Pi-hole](https://docs.pi-hole.net/group_management/) | Yes, including lists | Block-all pattern plus allow entries; not tested | Same |
| [Blocky](https://0xerr0r.github.io/blocky/latest/configuration/) | Yes, with schedules | Yes, documented | No web interface; configured in a file |
| [eBlocker](https://eblocker.org/en/) | Per-child users and time limits | Not found in its documentation | Replaces AdGuard; parental guide is from 2021 |
| [Ferrous DNS](https://github.com/ferrous-networking/ferrous-dns) | Yes, with schedules | Not documented | Started January 2026, 53 stars |

They see one device, too, until the router change is made.

Add-ons for AdGuard: [Lantern Watch](https://github.com/LanternWatchApp/lantern-watch)
runs on GL.iNet routers and has no only-listed-sites mode.
[AdGuard Rule Control](https://github.com/guitar82/adguard_rule_control) has
homework and bedtime profiles but needs Home Assistant.
[Parental](https://github.com/jesusgarrigues/parental) grants temporary
exceptions; it is from October 2026.

## AdGuard Home 1.0

[1.0.0](https://github.com/AdguardTeam/AdGuardHome/releases/tag/v1.0.0) came out
2026-11-19 with a new interface; 1.0.3 is current. The configuration needs no
migration. Some old API calls are gone; none that the mode switch needs.
