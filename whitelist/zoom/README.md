# Zoom: from published sources

Collected 2026-12-25 from published sources. It covers joining by link or meeting
ID without a Zoom account, in the app or a browser. No meeting was entered: the
checks stop before the last Join button.

Under the combined list `zoom.us/join`, a meeting link's page and the browser
client's name and passcode page open. The browser client runs a human check
there: reCAPTCHA from `www.google.com` (in `../google-search/`), or hCaptcha
when that host is blocked. A parent
[reported](https://community.zoom.com/meetings-2/recaptcha-error-on-chromebook-that-only-allows-approved-sites-18004)
that joining failed with a reCAPTCHA error on a Chromebook that allows only
approved sites.

The installed Zoom app was not tested. The list has every host Zoom's article
gives for it except those under "Left out" below. The article does not say
whether the app runs a human check. A host can require
participants to sign in to Zoom.

## Candidate list: `domains.txt`

| Entry | Why | Also opens |
|---|---|---|
| `zoom.us`, `zoom.com` | Meetings, accounts, support | Nothing else |
| `gstatic.com`, `googleapis.com` | Zoom's article lists them for "All Zoom Clients" and "User's web browser", with no reason | See `../gmail/README.md` |
| `hcaptcha.com` | Same rule in the article; the human check | Nothing else |
| Certificate check hosts | Same article | Nothing: not websites |

Left out: `cdn.cookielaw.org` (cookie banner), `googletagmanager.com`
(analytics), `zoomapp.cloud` (Zoom Apps), `zoomstatus.com`.
[CleanBrowsing](https://cleanbrowsing.org/support/troubleshooting/allowlist-domains)
lists only `zoom.us` and the US government `zoomgov.com`.

## What DNS filtering cannot do

Zoom's rules for meeting audio and video list IP ranges only, no hostnames, so
the whitelist does not affect them. It publishes [IP ranges](https://assets.zoom.us/docs/ipranges/Zoom.txt) and
ports (TCP 80, 443, 8801, 8802; UDP 443, 3478, 3479, 8801 to 8810). A
[2022 Princeton study](https://www.cs.princeton.edu/~jrex/papers/zoom22.pdf)
saw two-person meetings connect directly to the other participant. Connections
made to an address, not a name, never pass through AdGuard.

## Ready-made definitions

AdGuard Home has no Zoom service, neither in the 0.107.79 build nor in its
[registry](https://github.com/AdguardTeam/HostlistsRegistry). The Pi-hole and
anudeepND community lists checked have no Zoom entry. v2fly has a
[three-domain list](https://github.com/v2fly/domain-list-community/blob/master/data/zoom).

Vendor article:
[KB0060548](https://support.zoom.com/hc/en/article?id=zm_kb&sysparm_article=KB0060548).
