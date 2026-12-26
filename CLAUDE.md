# parental-controls

`README.md` lists the folders. This repo is public: no names, home network
addresses, MAC addresses, passwords, cookies or signed URLs. Examples use
192.168.10.0/24 and 192.168.20.0/24.

- `profiles.json` and `sites/*/domains.txt` are the single source of what opens.
  `app/profiles.py` is the only place that reads them and builds rules.
- The app must not know any profile: no profile's id, name, colour or behaviour
  in the code. `lab/app_test.py` runs it with a set it has never seen.
- Nothing is pasted into AdGuard for a profile; the app writes it.
- What is particular to a network goes in `/etc/modes.env`, not in the repo.
- The block rule is `*$denyallow=...,dnstype=~CNAME`, never `@@` exceptions,
  which switch off safe search, service blocks and the ad list.
- Lab tests must not touch the DNS, proxy, firewall or browsers of the computer
  they run on. Run `lab/leaktest.py` after changing the sandbox, proxy, harness
  or probe.
- Run `lab/app_test.py --shots DIR` after changing `app/`, and look at the
  pictures. Run `lab/devices.py` after changing `router/` or what the router
  sends the app.
- Run `lab/install_test.py` after changing `app/install.sh`, `app/update.py` or a
  systemd unit. A mistake there reaches every installation that updates itself.
- An older version may have to run on newer state (going back): add fields to
  `modes.json` and the updater's status file, do not rename or remove them.
- Every push to the followed branch is a release. Its commit subject is what
  people read in the app.
- The app uses the standard library only and must run on Python 3.11.
- The app is used mostly on phones: check 320 and 390 px, light and dark.
- A device's "mode" in the code is the id of its profile. On screen say profile.
- A schedule acts once per change. Never make it enforce one.
- Site logins come from the environment (`IEW_USER`, `IEW_PASS`).
- `browsers/mac.mobileconfig` is generated: run `browsers/build-mac.py` after
  changing a policy file.
- Router settings go through UCI, so they show in the web interface.
- Keep documents technical: no advice about which sites suit children.
