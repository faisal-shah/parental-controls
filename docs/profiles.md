# Profiles

A profile says what a device may open. `profiles.json` holds them all, and the
app knows nothing about any of them beyond this file: rename them, change them,
add or remove some.

## Using your own

1. Fork this repo and edit `profiles.json`, or keep a copy elsewhere and point
   `profiles` in `/etc/config/adguard-profiles` at it. The copy must be readable by everyone
   on the router, because the app does not run as root.
2. `python3 app/server.py check` finds mistakes and says where they are.
3. Push it, and update in the app: *Version*, at the foot of the page. With a
   copy elsewhere, `service adguard-profiles check` and then `service adguard-profiles restart` on the
   router.

The app writes the rules into AdGuard. Nothing is pasted or set up there per
profile.

What should hold for every device belongs on AdGuard's own pages, which profiles
follow unless they say otherwise. Give a profile a list of its own only for what
differs, or the two lists have to be kept the same by hand.

An allow rule on AdGuard's pages does not open a site under a profile with `only`,
unless it has `$important`, as those that AdGuard's *Unblock* button writes. Its
DNS allowlists do too, and so does a DNS rewrite, for its name. *What they do* in
the app names them. The same goes for a site in `block_sites` or `block_services`.

## A profile

```json
{
  "id": "homework",
  "name": "Homework",
  "says": "The school's sites and Wikipedia.",
  "color": "#5b3fa8",
  "picture": "book",
  "only": ["wikipedia", {"name": "My school", "domains": ["school.example"]}]
}
```

| Setting | Meaning |
|---|---|
| `id` | What devices and schedules remember. Changing it makes a new profile |
| `name`, `says` | What people see: a short name, and one line about it |
| `color` | `#rrggbb`. The app picks white or dark text to go on it |
| `picture` | A file from `app/static/pictures/`: `book`, `door`, `kite` or `moon`. May be left out |

What it does. Everything left out follows AdGuard's own settings:

| Setting | Meaning |
|---|---|
| `only` | Only these open. Each is a folder in `sites/`, or a name with its domains. `[]` means nothing opens |
| `block_sites` | Domains blocked in this profile, besides what AdGuard blocks |
| `block_services` | The same for [AdGuard's services](https://github.com/AdguardTeam/HostlistsRegistry/tree/main/services), such as `tiktok` |
| `lists` | `false`: AdGuard's block lists and custom rules do not apply |
| `services` | `false`: the services blocked in AdGuard are open |
| `adult`, `malware`, `safe_search` | `true` or `false`: on or off, whatever AdGuard is set to |

A domain includes its subdomains. `lists: false` cannot go together with `only`,
`block_sites` or `block_services`, because AdGuard then ignores every rule for
the device.

`default`, beside `profiles`, is the profile of a device nobody has set up, until
it is switched in the app. It is also what a device gets when its profile is
removed from the file.

A profile where nothing opens:

```json
{"id": "night", "name": "Night", "says": "Nothing opens.", "color": "#1d2b53", "picture": "moon", "only": []}
```

## Site lists

`sites/NAME/domains.txt` holds the domains a site needs to work, one per line.
Its first line is the site's name. A site usually needs more than its own
domain; [sites/README.md](../sites/README.md) says which lists are tested, and
[lab/README.md](../lab/README.md) how to find what is missing.
