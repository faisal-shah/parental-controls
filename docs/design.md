# Why it works this way

The findings behind the design, from 2026-12-26. `../README.md` shows the whole
system, `profiles.md` how to write a profile, and `../app/README.md` how the app
behaves.

## Profiles in AdGuard Home

AdGuard Home (1.0.3) has no named profiles. It has the parts:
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
- A profile without AdGuard's layer but with rules of its own is the exception: there that is
  the aim. AdGuard's filtering switch would turn off the profile's rules too, so it stays on,
  and `@@*$ctag=...` sets the lists aside. The profile's own rules have `$important` and win over it.
- AdGuard has 21 client tags, and a profile with rules needs one of its own.
- AdGuard loads changed rules in the background, within about a second. That
  happens when profiles are edited, not when a device is switched.

## Everything on the router

AdGuard has to see which device asks. On the devices' own router it does: each
lookup arrives with the device's address, whatever DNS server the device was told to
use, because one firewall rule catches all of port 53. On a machine outside that
router it would see only the router, and the addresses would have to be carried there.

- **AdGuard matches MAC addresses only when it is the DHCP server itself**, so the app
  gives it the current IP addresses. It reads them where the router keeps them:
  `/tmp/dhcp.leases`, and `/proc/net/arp` for devices with a fixed address.
- **dnsmasq stays**, on port 54, for DHCP and the names ending in `.lan`. AdGuard asks
  it for those and for the names behind local addresses.
- **DNS works over IPv4 only.** AdGuard listens on the router's IPv4 address alone. A
  lookup over IPv6 is refused at once, and the device asks over IPv4. An IPv6 address
  changes often and says less about whose it is.
- **The router's own lookups go to Cloudflare**, not to AdGuard. It has no battery for
  its clock and must reach its time servers, and it must be able to fetch updates,
  also when AdGuard does not run. No profile applies to it.
- **Flash memory** wears out with writing. The app writes its file only when something
  changes; AdGuard writes its query log every thousand lookups.
- Measured on a Linksys E8450 (2 cores, 512 MB, 83 MB of storage): AdGuard, its list
  and Python take 24 MB of storage, compressed.

The app's updater is a separate program, started by an event on OpenWrt's `ubus`, the
one thing that the app's user may send. So a mistake in the web page's code gives
nobody the rights of root.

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
  expire: 1 to 5 minutes for many sites, an hour for some. AdGuard's *Override maximum
  TTL*, on its DNS settings page, puts a limit on that for every device.

## Schedules act once

A schedule switches the profile at the start and the end of a period and does
nothing in between. Enforcing it all the time would undo a profile set by hand
within a second. The house schedule and a device's own periods are merged into
one day per device before anything acts on it, so a house change that falls
inside a device's own period does not exist for that device.

## The internet switch is in the firewall

A profile that opens nothing is not the same as no internet: names a device already knows,
and apps that connect to a fixed address, still work. So the switch is a rule in the
kernel, by MAC address, before OpenWrt's own rules. It is a table of its own because
those of OpenWrt are written anew whenever its firewall restarts, and because one table can be
replaced in one step, so there is no moment with half of the rules.

The app takes the table out when it ends. Otherwise a version from before this, or
no app at all, would leave a device without internet and nothing to switch it on with.

The same table counts the bytes of each device. Sets with counters do that without a
rule for each device, and the app reads them every 10 seconds. AdGuard's log is not
copied: its interface finds a device's lookups in a tenth of a second.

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

Add-ons for AdGuard: [Lantern Watch](https://github.com/LanternWatchApp/lantern-watch)
runs on GL.iNet routers and has no only-listed-sites mode.
[AdGuard Rule Control](https://github.com/guitar82/adguard_rule_control) has
homework and bedtime profiles but needs Home Assistant.
[Parental](https://github.com/jesusgarrigues/parental) grants temporary
exceptions; it is from October 2026.
