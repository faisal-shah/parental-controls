# Profiles

A profile says what a device may open. It is made of three things:

- **AdGuard's layer**: what AdGuard blocks for every device, all of it, part of it or none.
- **Everything else** opens, or is blocked. When it is blocked, only the **allowed
  services** of the profile open.
- Its **blocked services**, on top of that: AdGuard's, or lists of domains.

**If anything blocks a site, it is blocked.** Allowing a service only takes it out of
"everything else is blocked".

Profiles and services come from two places:

| | Where | Who changes it |
|---|---|---|
| Built in | `profiles.json` and `sites/`, with each version of the app | Whoever pushes to the repo. The app shows them and copies them |
| Your own | The app's state on the router | Anyone with the app's password, on its *Profiles* page |

The app knows nothing about any built-in profile beyond `profiles.json`: rename them,
change them, add or remove some.

## Your own, in the app

*Profiles*, at the top of the page, has three parts: the profiles, the services to
allow and the services to block. A built-in one can be copied and the copy changed.

- **A service of your own** is a name and a list of domains, typed or from a text file:
  one domain per line, `#` for notes. Each includes its subdomains. A single page of a
  site cannot be listed, and `com` or `co.uk` cannot either. The app says which lines it left out.
- **AdGuard's services** are read from AdGuard each time, in its own sections.
- **Changing a service** changes every profile that uses it. One in use cannot be deleted.
- **Deleting a profile in use** asks for another to take its place on devices and in schedules.
- **Clashes** are shown while you edit: what the profile allows and something else in it blocks.
- **AdGuard's layer** goes as a whole, or without some of its parts. Its block lists cannot
  be left out alone.
- **At most 21 profiles** can have services of their own, less the tags that your own clients
  in AdGuard use: see [design.md](design.md#profiles-in-adguard-home).

They stay through updates and are in the router's backup. *Save a copy* writes them to one
file, and *Restore from a file* adds what such a file has: one that is there already
becomes as it is in the file, and nothing is deleted.

If a version no longer has a built-in service that a profile of yours uses, the service
becomes one of your own, with the domains it had. A message says so.

## Changing the built-in ones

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
DNS allowlists do too, and so does a DNS rewrite, for its name. The app names them
where it shows what a profile does. The same goes for a site in `block_sites` or `block_services`.

## A profile in `profiles.json`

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
| `id` | What devices and schedules remember. Changing it makes a new profile. It cannot begin with `own-` |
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

A domain includes its subdomains. `lists: false` together with `only`,
`block_sites` or `block_services` needs `services`, `adult`, `malware` and
`safe_search` to be `false` too: AdGuard cannot leave out its lists alone then.

`default`, beside `profiles`, is the profile of a device nobody has set up, until
it is switched in the app. It is also what a device gets when its profile is
removed from the file. `start` names the folders in `sites/` that a new profile, made in
the app, allows at first when everything else is blocked.

A profile where nothing opens:

```json
{"id": "night", "name": "Night", "says": "Nothing opens.", "color": "#1d2b53", "picture": "moon", "only": []}
```

## Site lists

`sites/NAME/domains.txt` holds the domains a site needs to work, one per line.
Its first line is the site's name. A site usually needs more than its own
domain; [sites/README.md](../sites/README.md) says which lists are tested, and
[lab/README.md](../lab/README.md) how to find what is missing.
