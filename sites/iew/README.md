# IEW course streaming, signed in: result

Measured 2026-12-25 with desktop Chromium in the lab (`lab/`). The list is
`domains.txt`; "works" is defined in `CHECKLIST.md`.

## The list

| Entry | Why | Without it | Also opens |
|---|---|---|---|
| `iew.com` | Site, sign-in, video pages | Nothing loads | Nothing else |
| `iewtoolbox.lovemygroups.com` | `iew.com/toolbox` leads here | Toolbox does not open | Nothing else |
| `mux.com` | Video streams. Mux [recommends the wildcard](https://www.mux.com/docs/core/content-security-policy) because its server names change | Not tested alone | Mux's own site; videos other sites host there, by exact address |
| `cdn.jsdelivr.net` | The video player's code | Videos do not play | Public code packages. Web pages are served as plain text |
| `storage.googleapis.com` | All 24 files on the Files page; chapter markers | Videos play without chapter markers; files do not download | Any public file or page in Google Cloud Storage, by exact address |
| `licensing.bitmovin.com` | The player's licence check | The test video still played; kept because the player's maker does not document what happens | Nothing else |
| `fonts.googleapis.com`, `fonts.gstatic.com`, `use.fontawesome.com` | Fonts and icons | Not tested alone | Fonts only |

All 96 video pages use the same player, stream host and storage host.

## Left out

`litix.io` (video statistics, already blocked by the ad list),
`api.goaffpro.com`, `www.googletagmanager.com`, `www.google.com` and the
advertising hosts. Every check passes without them.

## Published lists

None found. IEW's FAQ does not cover streaming problems and names no domains.
Some public IEW pages embed Vimeo or YouTube; those stay blank.

## Not covered

- Inside the Toolbox: it has separate accounts, so only its front page was
  tested.
- Live chat, shop and checkout. Phones and tablets.
