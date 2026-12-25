# parental-controls

Filtering for the children's devices on a home network, built on
[AdGuard Home](https://github.com/AdguardTeam/AdGuardHome) and an OpenWrt router.

| Folder | Holds | State |
|---|---|---|
| `browsers/` | Chrome and Firefox policies, and their installer | Ready |
| `whitelist/` | Study mode: the only sites that open | Tested, except what `whitelist/README.md` lists |
| `router/` | OpenWrt settings that let AdGuard see each device | Tested on virtual machines |
| `docs/modes.md` | How each device gets its own mode; the planned profile app | App not written |
| `lab/` | The tests: sandboxed browser, private AdGuard, virtual network | |

## Browser policies

```sh
sudo browsers/install.sh
```

installs them for every account on a Linux computer. Restart the browsers after.
To see them applied, open `chrome://policy` or `about:policies`.

| Setting | Chrome | Firefox |
|---|---|---|
| No private browsing | [`IncognitoModeAvailability: 1`](https://chromeenterprise.google/policies/#IncognitoModeAvailability) | [`DisablePrivateBrowsing`](https://firefox-admin-docs.mozilla.org/reference/policies/disableprivatebrowsing/) |
| No DNS over HTTPS, which would get around AdGuard | [`DnsOverHttpsMode: off`](https://chromeenterprise.google/policies/#DnsOverHttpsMode) | [`DNSOverHTTPS`](https://firefox-admin-docs.mozilla.org/reference/policies/dnsoverhttps/), off and locked |

The installer replaces an existing `policies.json` for either browser. Chromium,
Edge and Brave read other folders and are not covered.

## AdGuard Home settings

| Setting | Value |
|---|---|
| Upstream DNS | [Cloudflare for Families](https://blog.cloudflare.com/introducing-1-1-1-1-for-families/): `1.1.1.3`, `1.0.0.3`, `2606:4700:4700::1113`, `2606:4700:4700::1003`. Blocks malware and adult content |
| Safe search | On for Google, Bing, DuckDuckGo, Ecosia, Pixabay, Yandex and YouTube. Brave Search, Yahoo and Startpage are not covered |
| Rate limit | 1000. The default of 20 a second counts a whole /24 network, and one page can ask for more |

YouTube has two levels of
[restriction](https://knowledge.workspace.google.com/admin/youtube/manage-your-organizations-youtube-settings).
Google calls Strict the most restrictive, though it does not block everything,
and says Moderate makes a much larger collection of videos available. Both hide
comments. AdGuard uses Moderate. Neither is YouTube Kids.
