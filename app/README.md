# Parental Controls

A web page that puts each device on a profile, switches its internet off and on, and
shows what it did. It tells AdGuard Home, which does the filtering, and the router's
firewall. It runs on the router, on Python 3.13 and nothing else.

What a profile is and how to write one: [docs/profiles.md](../docs/profiles.md).
A device's *mode*, in the code and the state, is the id of its profile.

| File | Holds |
|---|---|
| `server.py` | The server, and the logic for devices, timers, schedules and pairing |
| `profiles.py` | Reads and checks `profiles.json` and `sites/`, and builds AdGuard's rules |
| `library.py` | Profiles and services made in the app: checking, changing, saving to a file and restoring |
| `links.py` | How each device is connected: by which port, or by Wi-Fi |
| `outside.py` | Whether the router has internet, and if not, what to do about it |
| `signs.py` | Whether the cable from the internet is bad, or the air full of other Wi-Fi networks |
| `internet.py` | The firewall: which devices may use the internet, and how much each uses |
| `activity.py` | The numbers for the graphs, and AdGuard's log of lookups for each device |
| `history.py` | What was changed, when and from where |
| `static/index.html`, `app.js` | The parent's page: devices, timers, schedules, updates |
| `static/device.js` | The page of one device, or of all: profile, internet, and the graph and log of what it did |
| `static/library.js`, `history.js`, `notices.js`, `router.js`, `wifi.js` | Its *Profiles*, *History*, *Notifications* and *Router* pages |
| `static/setup.html`, `setup.js` | The page a child's device opens |
| `static/profile.js`, `app.css`, `pictures/` | How a profile looks, for both |
| `static/qr.js` | The QR code to add a device |
| `install.sh`, `adguard-profiles.init`, `capabilities.json` | Installing, the service, and the one right it has |
| `updater.py`, `adguard-profiles-update.init` | Updating and going back, from the page |
| `router.py`, `adguard-profiles-router.init` | The router's own network, and what else needs root, apart from the app |
| `passwords.py` | The hashes of the passwords of AdGuard's pages and of the router |
| `wifi.py`, `radio.py` | Used by `router.py`. The radios: listening, channels, and the Wi-Fi of the router in front; and the arithmetic of the suggestion |

## Install

```sh
sh -c "$(wget -qO- https://raw.githubusercontent.com/faisal-shah/parental-controls/main/app/install.sh)"
```

on the router, as the [main README](../README.md#2-the-app) says. There its service, folders
and settings are called `adguard-profiles`. Settings are in `/etc/config/adguard-profiles`:

| Option | |
|---|---|
| `adguard_user`, `adguard_password` | The app's own login to AdGuard |
| `password` | The app's first PIN, 6 digits. One chosen in the app, with *Change PIN*, takes its place |
| `adguard_url` | `http://127.0.0.1:3000` if left out |
| `port` | 8080 |
| `network` | `lan`: the OpenWrt network whose devices are filtered |
| `repository` | Where updates come from: `faisal-shah/parental-controls` |
| `previews` | `1` to be offered releases too that GitHub marks as pre-release |

| To | Run |
|---|---|
| Change a setting | `uci set adguard-profiles.main.port=8081; uci commit adguard-profiles; service adguard-profiles restart` |
| Look at the settings and profiles for mistakes | `service adguard-profiles check` |
| Update without the page | The installation, again |
| Get in again after forgetting the PIN | `service adguard-profiles pin`: the first one is valid again, and shown |
| Take the app out | `service adguard-profiles remove`. Every device follows AdGuard's own settings, as before the app. The devices are kept, and the installation brings them back; to forget them too, delete `/opt/adguard-profiles` and `/etc/config/adguard-profiles` |

## When something is wrong

| What | Do |
|---|---|
| A site or device does not work | Put the device on another profile. If that does not help, it is not this app |
| The bell at the top has a number | So many messages are on its page *Notifications*. Each says what is wrong and what to do, and goes when its cause is gone |
| A new version misbehaves | *Version* at the foot of the page, *Go back* |
| The page does not open | Devices keep their last profiles, and their internet off or on. On the router's page, System > Startup, restart `adguard-profiles`; stopping it gives every device the internet back; `logread -e python3` says why it stopped |

When the router has no internet, the first message under the bell says why, as far as that can be seen: the router
has just started, no cable, a Wi-Fi in front that does not let it in, no address from the box in front, only IPv6, a network that wants a login, nothing outside
answers, the DNS servers do not answer, or AdGuard gets no answers. It looks each half minute while the page is open, and
each five minutes otherwise, with one HTTP request to `cp.cloudflare.com` and one lookup by AdGuard.

It also says when the cable from the internet was out three times within a day, each five minutes counted once; when that cable carries less than 1000 Mbit/s
although both ends can do that; and when the air is [full](#its-wi-fi).

## Versions and updates

*Version N*, at the foot of the page, looks for newer versions and shows what they
change, with a button to install the newest. **Nothing is looked for or installed by
itself**: this is a router, so a person decides what new code it runs. Below it are
the versions that ran here before, up to four, to go back to; that needs no internet.

A version is a [release on GitHub](https://github.com/faisal-shah/parental-controls/releases)
with a tag such as `app-35`. What is pushed without one is not offered.

```mermaid
sequenceDiagram
    participant P as Page
    participant A as App, no right to install
    participant U as updater.py, root
    participant G as GitHub
    P->>A: update to version 13
    A->>U: request file, and an event that starts it
    U->>G: download that version, over HTTPS
    U->>U: unpack it beside the running one,<br/>and look at the settings and profiles with it
    U->>A: start the new version, watch it for 40 s
    alt it does not start or stops, or the power went
        U->>A: start the version before again,<br/>with its devices and schedules
    end
    U-->>P: what happened, through the status file
```

- **Each version has its own folder** in `/opt/adguard-profiles/versions/`. An update cut short
  by a power failure is undone when the router starts.
- **Going back** also brings back that version's `profiles.json`. Devices and
  schedules stay, and so do your own profiles and services.
- Whoever can make a release there can write code that runs as root on this router
  once it is installed. Protect that account, or follow a fork: `repository`.

`logread -e python3` has the updater's log too.

## The router

The page *Router* shows how the router is set. The app has no rights but one, so what needs
more is done by `router.py`, as root and only for the time that takes. The app leaves a request and wakes it with an event,
as it does the updater. It accepts these:

| Request | Done if |
|---|---|
| Look which networks there are | always |
| Move the router's network | the new one is on its own list of free ones |
| Change the password of AdGuard's pages | always. The app asks for the PIN |
| Change the router's password | the request has the one it has now. So whoever knows the PIN, or takes over the app, cannot do it |
| Listen on the Wi-Fi channels | always |
| Change channels | they are among those that it found when it listened |
| Get the internet by a Wi-Fi, or by cable | it heard that Wi-Fi. It goes back by itself if there is no internet |

What it found is in `/var/run/adguard-profiles-router/status.json`; `logread -e python3` has its log.

### Its network

The router's network must be another one than every network that its devices are to reach. The app
shows it under *Router*, and there it can be changed to one of those that are free.

```mermaid
flowchart TD
    U["A network comes up, every six hours,<br/>or somebody asks"] --> F{"Does the router in front<br/>have the same?"}
    F -->|yes: there is no internet| M["Move to a free one, at once"]
    F -->|no| P["Ask all addresses of its own network,<br/>and of the free ones, through the router in front"]
    P --> A{"Does one of its own answer?"}
    A -->|yes| N["A notice in the app,<br/>with the free ones to choose from"]
    A -->|no| O[Nothing to do]
    N -->|a person chooses| M
```

What does not answer a ping, or was off, is not found until it does. `192.168.x.1` of a network with the same numbers
as its own cannot be told from the router itself.

With a move go the fixed addresses and port forwards that name one of the old addresses, and every device gets a new
one: cables and Wi-Fi are off for some seconds, so that the devices ask. One behind a switch does not notice, and
has no internet until it asks by itself, half an hour at most. A move that a power failure cuts short is finished when the router starts.

### Its Wi-Fi

The page shows, for each radio, the other networks nearby and how much room is left on each channel, and
suggests one. Until the first device is set up, the router does this by itself each time it is switched on. Later it listens only when somebody asks, because the Wi-Fi pauses for some seconds
meanwhile, but it counts all the time how long others send on its channel. If that was half of the time or more for most of an hour, the app says so under its bell for a day, with a button to listen;
not if somebody has done that in the last seven days. A channel's score is

> width × min(log₂(1 + signal / noise), 10) × share of the time in which it is free

| | From |
|---|---|
| Signal | −60 dBm, as from a phone one or two rooms away. For the router in front: as measured |
| Noise | What the radio measures, with every network under −82 dBm, for which a radio does not wait, and on 2.4 GHz every one that overlaps from a neighbouring channel |
| Free | What the radio measured, or 92 % for each other network on the channel, whichever is less |

The one in use stays unless another is 15 % better. Channels with radar can be chosen but are not suggested: the Wi-Fi must leave
one, for half an hour, when it hears a radar. The same measurement always gives the same suggestion.

**The internet can come by the Wi-Fi of the router in front**, instead of a cable. The app shows the networks that the router heard,
suggests the band, and asks for the password. If that brings no address within a minute, or the power goes meanwhile, all goes back to what it was.
The radio that is joined has the channel of the router in front, for the devices of this one too, and carries everything twice, so
at half the speed; the others are for the devices alone. This router may then have another address in that network, which
port forwards to it and WireGuard from outside need to know.

## What it does in AdGuard

- **Rules**, in Filters > Custom filtering rules, between two comment lines.
  The rest of that page is yours.
- **Clients**, one for each device, with its profile's settings, and *Everything
  else*. That one has the router's whole network as its address and so catches
  every device that is not set up. Clients made in AdGuard are left alone, and one
  that has the address of a device here is named on the page. The exception is a
  client with nothing but the MAC address of a device set up here, and perhaps
  IP addresses: the app replaces it.

A rule finds its devices by a client tag, such as `user_child`. AdGuard has a
fixed set of 21, so the app hands them out itself, except those that
other clients use; a tag's name means nothing.
Profiles without rules of their own need none.

Every 30 seconds the app repairs its rules and clients if they were changed.

*Profiles* in the app shows each profile's effect, with AdGuard's settings at
that moment where the profile follows them, and makes and changes your own:
[docs/profiles.md](../docs/profiles.md#your-own-in-the-app).

## The internet

Each device has a switch for the internet, apart from its profile: the profile decides
what the device may open, and the switch whether anything at all. Each has timers
and schedules of its own, which do not know of each other. *Everything else* has a switch
too: off, only devices that are set up have the internet.

On the main page a card is green while the device has the internet and red while it is cut off;
the part with the profile has the profile's colour. Switching off all your devices asks first.
It can be for a time, after which the internet comes back, but not for a device that was
already off for longer.

The app has a table of its own in the router's firewall, `inet adguard_profiles`, for
IPv4 and IPv6. `nft list table inet adguard_profiles` shows it.

- **The internet is every address that is not a private one.** A device that is off
  still reaches the router, this app, AdGuard, printers and all else at home. If the router
  stands behind another one, that includes the network of the other.
- **It works at once**, also on what is running, such as a video or a call. Apps are told
  that the connection is refused, so they do not hang.
- **A device is its MAC address.** One that takes a new one counts as *Everything else*.
- **It stays if the app crashes.** If the app is stopped or removed, or while the router
  starts, every device has the internet; half a minute later each is as it was set.
- **Devices on the VPN** come in another way, and are neither switched nor counted.
- **Flow offloading** must be off, as it is in OpenWrt unless someone switched it on: it
  passes traffic by all firewall rules. The page says so if it is on.

For this the app has one right beside those of any user, `CAP_NET_ADMIN`, which is to
change the network's settings. It has none to read or write other files.

## What the devices did

*Activity*, on the page of a device, of *Everything else* or of all your devices.

- **The graph** has the average speed down and up, in bits per second as internet
  connections are sold; amounts are in bytes. Drag it, pinch it or turn the wheel. It
  has each minute of the last day, and each quarter of an hour of the last two weeks.
  Only traffic with the internet counts.
- **Lookups** is AdGuard's own log for that device: the names it asked for, and why one
  was blocked. It goes back as far as AdGuard keeps it: Settings > General settings there.
  A name shows that something on the device wanted that site, not that a person opened it.
  What a device looks up at another DNS service is not in it.

The numbers for the graph are in the router's memory only, about 60 kB for each device, because its
storage wears out from writing. They survive a restart of the app, and start again
after a restart of the router.

## History

The clock icon at the top opens the last 500 changes: profiles and internet switched, timers, schedules,
devices, profiles and services, logins, the PIN, the passwords and the version of the app.

- **Where from**: the device's name if it is on the router's own network, else its address and
  kind, such as `192.168.10.20 (iPhone)`. Everyone uses the same PIN, so there is no name
  of a person. Otherwise it says *Timer*, *House schedule* or *Its own schedule*.
- **Changes on AdGuard's own pages** appear as *In AdGuard*, within half a minute, without who
  made them: protection, filtering, blocked services, parental control, safe browsing, safe
  search, filter lists and custom rules. Those made while the app was stopped appear when it starts.
- **Not in it**: other settings of AdGuard, such as its clients and DNS servers, and wrong PINs.
- It is in `state/history.jsonl`, one line for each change, and in the router's backup.

`compare()` in `history.py` finds the changes from the state before and after each save. A new
field in the state that people change needs a line there.

## Which device is which

A device is its MAC address. Every second the app reads the router's DHCP leases and
its table of neighbours, and when an address changes it tells AdGuard.

To add a device, tap *Add a device* and scan the QR code with it, or type the code at
the address shown; or tap *Set up* beside it in the list of devices on the network. A device with a new MAC
address, or an IP address that two devices claim, counts as not set up. A device that
is away keeps its address, unless another device gets it.

The page shows how each is connected: *Wi-Fi*, or *Cable* and the number of the router's port.
It is what the router's bridge last heard (`/sys/class/net/br-lan/brforward`), and is kept in `state.json`. *Asleep or away*
means that the router has not heard the device since it was set up, *Not connected* that nothing is in the port that it was in. Behind a switch or an access point,
every device has the port that this is plugged into.

## Timers and schedules

This holds for profiles and for the internet alike; the two have separate schedules.

- A **timer** is for once: this profile until then, and after it another.
- The **house schedule** sets profiles for parts of the day, for all devices that
  are set up. A device can have **its own periods**. Where it has one, only that
  counts; at other times it follows the house schedule.
- *Everything else* has a schedule of its own and does not follow the house's.

```mermaid
stateDiagram-v2
    [*] --> Unscheduled
    Unscheduled --> Period: start: switch once, remember the profile before
    Period --> Period: next period starts: switch once
    Period --> Unscheduled: end: back to the remembered profile
    note right of Period
        Switched by hand here, the profile
        stays until the next start or end
    end note
```

A schedule acts only at the start and end of a period, never in between. A
change that came due while the app was stopped is made when it starts. A
scheduled change ends a running timer. After a schedule is edited or switched
on, it acts from its next change.

The *Schedules* switch turns all of them off, of both kinds; each device has a switch too.

*AdGuard protection* is the main switch of AdGuard's own page. Off, AdGuard blocks
nothing on any device, whatever its profile. AdGuard switches it on again by itself
after the time chosen. A change made on AdGuard's page shows here within half a
minute.

## State and security

- State is one file, `/opt/adguard-profiles/state/state.json`, written only when something changes. The one before
  it stays as `state.old`, and serves if the other is damaged; the page then says so.
- With less than 10 MB of storage left, the app empties AdGuard's query log: in a full storage no change could be
  kept. The history says when. With storage full all the same, the internet can still be switched.
- If the router's clock was ahead for a while, timers and schedules set by it are moved to the right time.
- The page is plain HTTP, for a home network. Do not expose it to the internet.
- The app runs as a user without rights. It cannot update itself, only ask
  `updater.py`, which takes nothing but a version from its own list.
- A PIN of six digits. Eight wrong tries from an address lock
  it out for five minutes, and forty from all addresses together lock every login for an hour: at that rate, trying
  all takes years. Who is logged in goes on. A login lasts 180 days on a device.
- `/etc/config/adguard-profiles` holds the app's own login to AdGuard, which may change everything there, and the first PIN. Only root can read it.
  A PIN chosen in the app is in the state file, which root and the app can read. Changing it logs out every other device.
- The PIN opens this app, and can give AdGuard's pages another password. It does not open the router.
- The setup page is open to every device. It only takes the code and
  shows the device its own profile.

The font is Nunito, under the SIL Open Font License
(`static/nunito-LICENSE.txt`).
