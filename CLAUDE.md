# parental-controls

`README.md` lists the folders. This repo is public: no names, home network
addresses, MAC addresses, passwords, cookies or signed URLs. Examples use
192.168.10.0/24 and 192.168.20.0/24.

- A site's `domains.txt` is the single source. `lab/study.py` generates
  `whitelist/study-mode*`; `lab/rules.py` is the only place that builds rules.
- The block rule is `*$denyallow=...,dnstype=~CNAME`, never `@@` exceptions,
  which switch off safe search, service blocks and the ad list.
- Lab tests must not touch the DNS, proxy, firewall or browsers of the computer
  they run on. Run `lab/leaktest.py` after changing the sandbox, proxy, harness
  or probe.
- Run `lab/app_test.py --shots DIR` after changing `app/`, and look at the
  pictures. Run `lab/devices.py` after changing `router/` or what the router
  sends the app.
- The app uses the standard library only and must run on Python 3.11.
- The app is used mostly on phones: check 320 and 390 px, light and dark.
- The mode called No filter on screen is `off` in the code, API and state.
- A schedule acts once per change. Never make it enforce a mode.
- Site logins come from the environment (`IEW_USER`, `IEW_PASS`).
- `browsers/mac.mobileconfig` is generated: run `browsers/build-mac.py` after
  changing a policy file.
- Router settings go through UCI, so they show in the web interface.
- Keep documents technical: no advice about which sites suit children.
