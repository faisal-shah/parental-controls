# Modes

A web page that puts each device in study, kid or no-filter mode. It tells
AdGuard Home, which does the filtering. Python 3.11 or later, no other packages.

| File | Holds |
|---|---|
| `server.py` | The server, and the logic for modes, timers, schedules and pairing |
| `static/index.html`, `app.js`, `app.css` | The parent's page |
| `static/setup.html`, `setup.js` | The page a child's device opens |
| `modes.service`, `modes.env.example` | systemd service and its settings |

## Install

On Debian 12 or later, as root:

```sh
git clone https://github.com/faisal-shah/parental-controls /opt/parental-controls
cd /opt/parental-controls/app
install -m 600 modes.env.example /etc/modes.env
python3 server.py hash-password            # put the line it prints in /etc/modes.env
editor /etc/modes.env                      # AdGuard's address and login, the router, the children's network
timedatectl set-timezone Region/City       # schedules use the machine's clock
cp modes.service /etc/systemd/system/
systemctl enable --now modes
```

Then open `http://APP_IP/` and log in. If the service fails with
`status=226/NAMESPACE` in a Proxmox container, turn on the container's Nesting
option.

If AdGuard's own page is on port 80 of the same machine, set `MODES_PORT`, and
the setup page's address then needs the port too.

## Modes in AdGuard

Each device is one AdGuard client. Its tag is what the study rule looks for.

| Mode | Client tag | Client settings |
|---|---|---|
| Study | `user_child` | Follow AdGuard's global settings |
| Kid | `user_regular` | Follow AdGuard's global settings |
| No filter (`off` in the code) | `user_admin` | Everything switched off |

The app also keeps two clients of its own: *Everything else*, which has the
children's whole network as its address and so catches every device that is not
set up, and *Study mode check*, which no device has and which lets the app ask
AdGuard whether the study rule works. Clients made in AdGuard are left alone.
Every 30 seconds the app repairs its own if they were changed.

*What they do* in the app shows each mode's effect from AdGuard's settings at
that moment, including the sites in the study rule AdGuard really has.

## Which device is which

A device is its MAC address. The router posts its list of MAC and IP addresses
to `/router/devices` every minute, and the app keeps the IP addresses in AdGuard
current. It takes the list only from `ROUTER_IP`.

To add a device, tap *Add a device* and type the code on it, at
`http://setup.home.arpa`; or tap *Set up* beside it in the list of devices on the
network. A device with a new MAC address, or an IP address that two devices
claim, counts as not set up.

## Timers and schedules

- A **timer** is for once: this mode until then, and after it another.
- The **house schedule** sets modes for parts of the day, for all devices that
  are set up. A device can have **its own periods**. Where it has one, only that
  counts; at other times it follows the house schedule.
- *Everything else* has a schedule of its own and does not follow the house's.

```mermaid
stateDiagram-v2
    [*] --> Unscheduled
    Unscheduled --> Period: start: switch once, remember the mode before
    Period --> Period: next period starts: switch once
    Period --> Unscheduled: end: back to the remembered mode
    note right of Period
        Switched by hand here, the mode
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
- One password, stored as a scrypt hash. Eight wrong tries from an address lock
  it out for five minutes. A login lasts 180 days on a device.
- `/etc/modes.env` holds AdGuard's administrator password; keep it mode 600.
- The setup page is open to the children's network. It only takes the code and
  shows the device its own mode.

The font is Nunito, under the SIL Open Font License
(`static/nunito-LICENSE.txt`).
