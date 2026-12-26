# Router

For OpenWrt 24.10 on the children's router, with AdGuard Home on its outside.
`../docs/modes.md` explains why.

Before the change:

1. **A backup.** Download one on System > Backup / Flash Firmware, *Generate
   archive*. Restoring it there brings everything back as it was. Never restore one
   in the minute after `apply.sh`.
2. **Fixed addresses.** AdGuard keeps the address it has now: this router's settings
   name it in several places. Give its machine and the app's a static address, and
   reserve this router's outside address in the main router's DHCP settings. If
   that one changes later, no device behind it can look anything up.
3. **A route back** on AdGuard's and the app's machines, that survives a restart.
   Without it the change stops DNS. `proxmox/create.sh` sets it for the app and, if
   asked, for AdGuard. By hand, in a Proxmox Debian container with a static
   address, add under `iface eth0 inet static` in `/etc/network/interfaces`:

   ```
   up ip route replace CHILDREN_NET via ROUTER_IP || true
   ```

   With DHCP, Proxmox drops that line when the container starts. Restart the
   container and look for the route in `ip route`.
4. **The port forward for DNS.** `apply.sh` changes the first one on Network >
   Firewall > Port Forwards, which must catch port 53. If yours has none, add one
   and drag it to the top: protocol TCP and UDP, source zone `lan`, external port
   53, internal zone `wan`, internal IP address AdGuard's, internal port 53.
5. **The device list.** Paste the line in `crontab`, with the app's address in it, on
   System > Scheduled Tasks, and save. Within a minute the app lists the
   devices. They can be set up there before anything changes for them.

Then, on the router (`ssh root@` and its address, with the password of its web page):

```sh
wget -O /root/apply.sh https://raw.githubusercontent.com/faisal-shah/parental-controls/main/router/apply.sh
sh /root/apply.sh ADGUARD_IP APP_IP CHILDREN_NET
sh /root/apply.sh confirm     # within 45 seconds, once a device can open a new site
```

If the internet stops, **wait one minute**. The old settings come back by
themselves, also if the router loses power or is unplugged before `confirm`.
`confirm` refuses until a device behind the router has had an answer from AdGuard.

If AdGuard or the app gets another address, set the route on it as in step 3, run
`apply.sh` again with the new address, and `confirm`. It changes the firewall and DHCP
settings that have AdGuard's old address; the table below lists them. For the app, also change the line in
Scheduled Tasks.

## If no device can open anything

1. See whether a device on the main router can. If not, it is the internet
   connection, and nothing here helps.
2. On AdGuard's page, see whether it runs. If not, start its machine.
3. If it runs, take out what depends on the route back. Either of these does it:
   - `sh /root/apply.sh undo` on the router. It needs no internet. Do what it says,
     also if it says to run it once more or not to restart the router.
   - On the router's web page, Network > Firewall > NAT Rules: untick
     `Keep-address-AdGuard` and `Keep-address-profile-app`, then Save & Apply.

   The devices can then open sites if AdGuard answers. AdGuard sees them as one
   device again, so its own pages apply to all of them and no profile has any effect.
4. If AdGuard has another address than before, give it the old one back. Or run
   `apply.sh` with the new one, which needs the app running too.
5. Restart the router.
6. If AdGuard's machine is broken for good, do without it until it is replaced. On
   Network > Firewall > Port Forwards, edit the one for port 53: internal IP address
   `1.1.1.1`. On Traffic Rules, untick your own rules that block other DNS, if there
   are any. Save & Apply. The devices then have internet without any filter.

`undo` leaves the other settings below as they are. They need nothing but AdGuard.
Running `apply.sh` again puts the two rules back.

## Afterwards

Afterwards AdGuard's query log shows each device's own address. Names ending in
`.lan` stop working on the devices: use IP addresses, or DNS rewrites in
AdGuard. Those do not work for a device whose profile has `lists` off.

| Setting | Page in the web interface |
|---|---|
| Send IPv4 DNS to AdGuard; catch IPv6 DNS | Network > Firewall > Port Forwards |
| When AdGuard moves: your own rules for its address, the router's own lookups, and the DNS server that devices are told | Network > Firewall, Network > DHCP and DNS > Forwards, and Network > Interfaces > lan > DHCP Server > Advanced Settings |
| Refuse IPv6 DNS, so that devices use IPv4, and DNS over TLS | Network > Firewall > Traffic Rules |
| Keep device addresses towards AdGuard and the app | Network > Firewall > NAT Rules, action ACCEPT |
| Stop offering IPv6 DNS | Network > Interfaces > lan > DHCP Server > IPv6 Settings, Local IPv6 DNS server |
| Send the device list: `crontab`, with the app's address | System > Scheduled Tasks |
| Copy all of it to another router | System > Backup / Flash Firmware |
