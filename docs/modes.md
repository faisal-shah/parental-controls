# Why it works this way

The findings behind the design, from 2026-12-25. `../README.md` shows the whole
system, `profiles.md` how to write a profile, and `../app/README.md` how the app
behaves.

## Profiles in AdGuard Home

AdGuard Home has no named profiles, in 0.107.79 or in 1.0.3. It has the parts:
rules can be limited to a client tag (`$ctag=`), and each device or group of
addresses can have its own safe search, filtering switch and blocked services. A
profile is one tag plus those settings, and a switch is one API call that takes
a few milliseconds. `lab/app_test.py` tests this; `HNW_AGH` chooses the version.

Limits:

- Public lists are on or off for the whole AdGuard. A profile can leave them all
  out, but not add one.
- A device's own blocked services replace the global ones; they do not add up. So
  a profile's extra services become rules, taken from AdGuard's own definitions.
- `only` is one `*$denyallow=...,important` rule. Allow rules (`@@`) would switch off safe
  search, blocked services and the ad list for the sites they name.
- AdGuard loads changed rules in the background, within about a second. That
  happens when profiles are edited, not when a device is switched.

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
   over IPv6 and refuses such lookups, because AdGuard could not tell which device
   they come from.
3. The router sends the app its list of MAC and IP addresses once a minute, with
   the line in `router/crontab`. The app has no router login. It accepts the
   list only from the router's address.

See `router/README.md` for where each setting is in the web interface.

Names ending in `.lan` stop working on the devices: only the router's dnsmasq
knows them, and AdGuard answers that there is no such name.

The router's own lookups, for the time and for its lists, come from the router's
address. No profile applies to it, only AdGuard's own settings: a router without a
clock battery has to reach its time servers whatever *Everything else* is on.

## Identity

- A device is its MAC address, because its IP address can change. AdGuard is
  given both.
- An exact address wins over a range in AdGuard, so one client for the whole
  children's network catches everything that is not set up.
- iPhones and iPads keep one MAC address per network by default, but forgetting
  the network can change it
  ([Apple](https://support.apple.com/en-us/102509)). Android's stays until a
  factory reset by default
  ([Android](https://source.android.com/docs/core/connect/wifi-mac-randomization-behavior)).
- A device that copies another's MAC address gets that device's profile, once the
  other is off the network.
- Names a device looked up before a switch stay in its own cache until they
  expire.

## Schedules act once

A schedule switches the profile at the start and the end of a period and does
nothing in between. Enforcing it all the time would undo a profile set by hand
within a second. The house schedule and a device's own periods are merged into
one day per device before anything acts on it, so a house change that falls
inside a device's own period does not exist for that device.

## Blocking DNS over HTTPS

When only listed sites open, a DoH server's name does not resolve, so only apps that connect to
a fixed address get past AdGuard. OpenWrt's banIP can block a
[published list](https://github.com/dibdot/DoH-IP-blocklists) of DoH servers
that is refreshed several times a day. None of its 1,662 IPv4 addresses matched
the 282 addresses of the 80 names in Study on 2026-12-25. VPNs and unlisted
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
