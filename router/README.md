# Router

For OpenWrt 24.10 on the children's router, with AdGuard Home on its outside.
`../docs/modes.md` explains why.

First give AdGuard's and the app's machines a route to the children's network,
`CHILDREN_NET via ROUTER_IP`, that survives a restart. Without it the change
below stops DNS.

```sh
sh apply.sh ADGUARD_IP APP_IP CHILDREN_NET
sh apply.sh confirm     # within 45 seconds, once a device can open a site
```

Unconfirmed, the router puts the old settings back by itself. Losing power
during the 45 seconds keeps the new ones, because they are already written.

| Setting | Page in the web interface |
|---|---|
| Send IPv4 DNS to AdGuard; keep IPv6 DNS on the router | Network > Firewall > Port Forwards |
| Keep device addresses towards AdGuard and the app | Network > Firewall > NAT Rules, action ACCEPT |
| Stop offering IPv6 DNS | Network > Interfaces > lan > DHCP Server > IPv6 Settings, Local IPv6 DNS server |
| Send the device list: `crontab`, with the app's address | System > Scheduled Tasks |
| Copy all of it to another router | System > Backup / Flash Firmware |
