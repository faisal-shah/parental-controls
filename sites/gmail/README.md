# Gmail

Collected 2026-12-25 from published sources. Checked 2026-12-31 on the profile
*Study* with the Gmail app on an Android tablet: the inbox, search, sending a mail
with a picture, receiving it and opening the picture. Gmail in the browser was not
tested. Under the
combined list its sign-in page opens, sometimes by way of a
`workspace.google.com` page (Google Drive list). No source says which hosts the
iOS app needs.

## Candidate list: `domains.txt`

| Entry | Why | Also opens |
|---|---|---|
| `mail.google.com`, `mail-attachment.google.com` | Gmail | Nothing else |
| `accounts.google.com` | Sign-in | Sign-in for every Google service |
| `googleapis.com` | Google's [Workspace hostname article](https://knowledge.workspace.google.com/admin/getting-started/set-up-a-google-workspace-host-name-allowlist) asks for all of it | Other Google APIs, and any public file or page in Google Cloud Storage |
| `gstatic.com` | Interface files | Static files only |
| `googleusercontent.com` | Attachments and images | Files uploaded by any user or hosted on Google Cloud |
| `apis`, `contacts`, `ogs`, `client-channel`, `clients1` to `clients6` under `google.com` | Google's [Gmail firewall article](https://knowledge.workspace.google.com/admin/gmail/advanced/gmail-firewall-settings) | Chrome sync and other Google client services |
| `inbox.google.com` | Seen in a [Gmail query log](https://github.com/pivpn/pivpn/discussions/1486) | |
| `android.clients.google.com`, `mtalk.google.com` and `alt1` to `alt8` | Android services and push | Push for every app |
| `push.apple.com` | iPhone and iPad push | Push for every app |

Exact names under `googleapis.com` are fragile: on 2026-12-19 a user
[reported](https://github.com/hagezi/dns-blocklists/issues/12924) that Gmail's
Android notifications stop when `notifications-ueeshp-pa.googleapis.com` is
blocked, "something changed" recently.

Google's Gmail article also lists `www.google.com`, which is in
`../google-search/`, and `play.google.com`, the Play Store, which is left out.

## Ready-made definitions

AdGuard Home has no Gmail or Google service, neither in the 0.107.79 build nor
in its [registry](https://github.com/AdguardTeam/HostlistsRegistry). v2fly has
only a list covering all of Google. The community lists
([Pi-hole](https://discourse.pi-hole.net/t/commonly-whitelisted-domains/212),
[anudeepND](https://github.com/anudeepND/whitelist)) fix breakage under ad
blocking and are not a complete list for whitelist mode.
