# Modes

A web page that puts each device on a profile. It tells AdGuard Home, which does
the filtering. Python 3.11 or later, no other packages.

What a profile is and how to write one: [docs/profiles.md](../docs/profiles.md).
A device's *mode*, in the code and the state, is the id of its profile.

| File | Holds |
|---|---|
| `server.py` | The server, and the logic for devices, timers, schedules and pairing |
| `profiles.py` | Reads and checks `profiles.json` and `sites/`, and builds AdGuard's rules |
| `static/index.html`, `app.js` | The parent's page |
| `static/setup.html`, `setup.js` | The page a child's device opens |
| `static/profile.js`, `app.css`, `pictures/` | How a profile looks, for both |
| `install.sh`, `modes.service`, `modes.env.example` | Installing |
| `update.py`, `modes-update.service`, `.path`, `.timer` | Updating and going back, from the page or at night |

## Install and update

On Debian 12 or later, as root:

```sh
git clone https://github.com/faisal-shah/parental-controls /opt/parental-controls
cd /opt/parental-controls
app/install.sh                             # creates /etc/modes.env
nano /etc/modes.env                        # fill it in; each line is explained there
timedatectl set-timezone Region/City       # schedules use this machine's clock
app/install.sh                             # starts the app
```

Then open `http://APP_IP/` and log in. Updates are made in the app, below. After
changing `/etc/modes.env`, or to update by hand:

```sh
cd /opt/parental-controls && git pull && app/install.sh
```

`install.sh` checks the profiles first. If there is a mistake it says where, and
the running app is left alone. A restart takes about a second and AdGuard keeps
filtering meanwhile. Pages that are open reload themselves.

If the service fails with `status=226/NAMESPACE` in a Proxmox container, turn on
the container's Nesting option. If AdGuard's own page is on port 80 of the same
machine, set `MODES_PORT`; the setup page's address then needs the port too.

## Versions and updates

*Version N*, at the foot of the page, shows the running version with its git
commit, what is newer, and the last ten versions to go back to. A version is a
commit on the branch the clone follows; its number is its place in the history.

```mermaid
sequenceDiagram
    participant P as Page
    participant A as App, no rights
    participant U as update.py, root
    participant G as GitHub
    P->>A: update to version 13
    A->>U: request file in /run/modes
    Note over U: systemd starts it for the file,<br/>and every night around 4 AM
    U->>G: git fetch, when checking
    U->>U: is it in the branch's history?
    U->>A: put it in place, install.sh, restart
    alt it does not start
        U->>A: put the version before back, restart
    end
    U-->>P: what happened, through the status file
```

- **Automatic updates** are off until switched on. They then install the newest
  version at night. One that did not start is not tried again.
- **Going back** also brings back that version's `profiles.json`, and switches
  automatic updates off. Devices and schedules stay. Versions from before
  `update.py` existed are not offered.
- **Files edited on the server** are never overwritten; the update is refused and
  names them. Keep changes in a fork, or use `PROFILES`.
- Whoever can push to the repo the clone follows can run code as root on this
  machine once an update is installed. Protect that account, or follow a fork
  that you update yourself.

`journalctl -u modes-update` has the updater's log.

## What it does in AdGuard

- **Rules**, in Filters > Custom filtering rules, between two comment lines: one
  that gives the setup page its address, then those of each profile. The rest of
  that page is yours.
- **Clients**, one for each device, with its profile's settings, and *Everything
  else*. That one has the children's whole network as its address and so catches
  every device that is not set up. Clients made in AdGuard are left alone.

A rule finds its devices by a client tag, such as `user_child`. AdGuard has a
fixed set of 21, so the app hands them out itself; a tag's name means nothing.
Profiles without rules of their own need none.

Every 30 seconds the app repairs its rules and clients if they were changed.

*What they do* in the app shows each profile's effect, with AdGuard's settings at
that moment where the profile follows them.

## Which device is which

A device is its MAC address. The router posts its list of MAC and IP addresses
to `/router/devices` every minute, and the app keeps the IP addresses in AdGuard
current. It takes the list only from `ROUTER_IP`.

To add a device, tap *Add a device* and type the code on it, at
`http://setup.home.arpa`; or tap *Set up* beside it in the list of devices on the
network. A device with a new MAC address, or an IP address that two devices
claim, counts as not set up.

## Timers and schedules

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

The *Schedules* switch turns all of them off; each device has a switch too.

## State and security

- State is one file, `/var/lib/modes/modes.json`. Delete it to start over.
- The page is plain HTTP, for a home network. Do not expose it to the internet.
- The app runs without rights of its own. It cannot update itself, only ask
  `update.py`, which takes nothing but a version from the branch's history.
- One password. Eight wrong tries from an address lock
  it out for five minutes. A login lasts 180 days on a device.
- `/etc/modes.env` holds that password and AdGuard's administrator password. Only
  root can read it.
- The setup page is open to the children's network. It only takes the code and
  shows the device its own profile.

The font is Nunito, under the SIL Open Font License
(`static/nunito-LICENSE.txt`).
