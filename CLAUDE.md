# parental-controls

`README.md` lists the folders. This repo is public: no names, home network
addresses, MAC addresses, passwords, cookies or signed URLs. Examples use
192.168.10.0/24 and 192.168.20.0/24.

- `profiles.json` and `sites/*/domains.txt` are the single source of the built-in profiles
  and services; a person's own are in the app's state (`app/library.py`).
  `app/profiles.py` is the only place that builds rules, for both.
- The app must not know any profile: no profile's id, name, colour or behaviour
  in the code. `lab/app_test.py` runs it with a set it has never seen.
- Nothing is pasted into AdGuard for a profile; the app writes it.
- AdGuard and the app run on the OpenWrt router. What is particular to a network goes
  in `/etc/config/adguard-profiles` there, not in the repo.
- The block rule is `*$denyallow=...,dnstype=~CNAME,important`, never `@@` exceptions,
  which switch off safe search, service blocks and the ad list. The one exception is
  `@@*$ctag=...`, for a profile that leaves AdGuard's layer out on purpose.
- Lab tests must not touch the DNS, proxy, firewall or browsers of the computer
  they run on. Run `lab/leaktest.py` after changing the sandbox, proxy, harness
  or probe.
- Run `lab/app_test.py --shots DIR` after changing `app/`, and look at the
  pictures.
- Run `lab/fault_test.py` too after changing how the app talks to AdGuard, saves,
  or follows schedules. A new action of the parent or router goes in its list.
- Run `lab/walk_test.py` with a few seeds after changing `app/static/`.
- Never rewrite the address in the history (`replaceState` with another URL): "Desktop site" in
  Android's Chrome goes back to the first one. What is not in the address goes in its state.
- Whatever is done in several steps, here or on the router, must end well when it
  stops after any one of them and is then tried again, or the machine restarts.
  Note what is about to be made before making it. Test that by breaking each step,
  not by listing the failures you can think of.
- Test actions in mixed orders, not only each one from a clean start. For a script
  with several commands, write down what each must do in every state it can meet.
- After every change on a router, ask whether a device can still look a name up.
- When a second defect turns up in the same part, ask what the part is for and
  whether something simpler does it, before mending it again.
- A message that tells people to remove or change something must be true, and safe
  to follow, in every state in which it can appear.
- What the lab cannot show is in `lab/README.md`, under *On a router*. Do that after
  changing `app/install.sh`, an `.init` file, or how the app reads devices.
- Break a new check once, to see that it can fail.
- When something fails, show the reason the system gives, in full.
- Run `lab/update_test.py` after changing `app/updater.py`. A mistake there reaches every
  router that is updated.
- `app/` and `lab/` are the same as in `openwrt-parental-controls`, but for the names, the ports, `app/install.sh` and the initial setup, which is only there. Change both.
- Run `lab/signs_test.py` after changing `app/signs.py`. It is to say nothing rather than something false.
- Run `lab/radio_test.py` after changing `app/radio.py` or `app/wifi.py`.
- `router.py` is root: it takes only what it knows, and checks it itself. What the router is set to is shown, and not changed without a person once a device is set up.
  Only when the network in front has the same addresses does it move away by itself.
- The devices use 192.0.2.1 for AdGuard, never the router's address in their network: that changes.
- A step that changes several files is noted first (`moving.json`, `joining.json`), or has an order in which a second try puts it right.
- Nothing is looked for or installed unless a person taps it: it is their router.
- Scripts for the router run in BusyBox: POSIX sh, no bash. `shellcheck app/install.sh app/*.init`.
- The router's flash memory wears out: write a file only when it has changed.
- There is one user, and no old formats to keep: change one where that makes the code simpler, carry the data over
  with a step in the update that brings it, and delete that step in the next release. Dead code goes at once.
- What must never happen: a device cut off, or a page that does not open, until a person repairs something by hand.
  A damaged file, full storage, a clock that is wrong and a service that is away each need an answer, and a test of it.
- What one who is not logged in sends is small, and is refused before it is read if it is not.
- The app and the recorder have releases of their own, and a push is neither. The next
  number of the app is one more than the last; the recorder's is the one in `manifest.json`.
  The title is what people read in the app. Make a release when a change that people notice is finished and tested:

  ```sh
  gh release create app-NUMBER --target "$(git rev-parse HEAD)" --title "What is new" --notes ""
  git archive --format=zip --prefix=site-recorder/ -o site-recorder-VERSION.zip HEAD:recorder/extension
  gh release create recorder-VERSION site-recorder-VERSION.zip --latest=false --target "$(git rev-parse HEAD)" --title "Site Recorder VERSION" --notes ""
  ```
- The app uses the standard library only, of the packages that `app/install.sh` installs,
  and must run on Python 3.13.
- The app is used mostly on phones: check 320 and 390 px, light and dark.
- There may be many profiles: choose one from a list (`chooser()` in `app.js`), never from
  a button for each.
- What a person can change goes into the history: `compare()` in `app/history.py` finds it
  from the state, so add new fields there.
- Every button shows its new state at once, that it is at work until the answer is
  there, and goes back with a reason if it fails: `api()` in `app.js` does this for
  each tap. A page that waits for its first data says so.
  When the app cannot be reached, the line above every page says so (`drawStatus()`), and goes when it is back.
  What takes the router longer than its answer goes into `JOBS`: that line names it, shows how far it is, and says how it ended,
  also when the phone loses its connection meanwhile.
- An error says what failed, whether anything was changed, and what to do. It stays
  until it is read, and offers to try again where that can help.
- The internet switch must not wait for AdGuard, nor a profile for the firewall. A device's
  profile and internet are two tracks (`TRACKS`) with the same timers and schedules.
- Whatever ends the app must take its firewall table out: nobody may stay cut off without a
  page to switch it on. The only right the app has is `CAP_NET_ADMIN`.
- On a live network, try the internet switch on test devices only, never on *Everything else* or all.
- AdGuard may take seconds to check a password. Use its session, never the password
  with each call; the lab's AdGuard is as slow on purpose.
- A device's "mode" in the code is the id of its profile. On screen say profile.
- The app is called Parental Controls on screen, and `adguard-profiles` on the router and in AdGuard's
  rules. Do not rename those: installed routers have them.
- A schedule acts once per change. Never make it enforce one.
- Site logins come from the environment (`IEW_USER`, `IEW_PASS`).
- The recorder keeps names of domains and no other part of an address, and sends nothing.
  Run `lab/recorder_test.py --shots DIR --adguard` after changing `recorder/`. A test browser
  never gets the real `DISPLAY` or `WAYLAND_DISPLAY`: with neither it cannot open a window.
- `browsers/mac.mobileconfig` is generated: run `browsers/build-mac.py` after
  changing a policy file.
- Router settings go through UCI, so they show in the web interface.
- Keep documents technical: no advice about which sites suit children.
