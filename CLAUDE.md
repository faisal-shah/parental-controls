# parental-controls

`README.md` lists the folders. This repo is public: no names, home network
addresses, MAC addresses, passwords, cookies or signed URLs. Examples use
192.168.10.0/24 and 192.168.20.0/24.

- A site's `domains.txt` is the single source. `lab/study.py` generates
  `whitelist/study-mode*.txt`; `lab/rules.py` is the only place that builds rules.
- The block rule is `*$denyallow=...,dnstype=~CNAME`, never `@@` exceptions,
  which switch off safe search, service blocks and the ad list.
- Lab tests must not touch the DNS, proxy, firewall or browsers of the computer
  they run on. Run `lab/leaktest.py` after changing the sandbox, proxy, harness
  or probe.
- Run `lab/devices.py` after changing anything in `router/`.
- Site logins come from the environment (`IEW_USER`, `IEW_PASS`).
- Router settings go through UCI, so they show in the web interface.
- Keep documents technical: no advice about which sites suit children.
