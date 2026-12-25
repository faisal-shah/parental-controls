# Khan Academy, signed out: result

Measured 2026-12-24 with desktop Chromium 160 in the lab (`lab/`).
The list is `domains.txt`; "works" is defined in `CHECKLIST.md`.

## The list

| Entry | Why it is listed | Without it | Other sites it opens |
|---|---|---|---|
| `khanacademy.org` | The site, its API, sign-in pages | Nothing loads | None. Some subdomains are Khan Academy pages hosted by Zendesk, Classy and Webflow; the providers' own names stay blocked |
| `kastatic.org` | Scripts, styles, images, fonts, program assets, videos | All 9 checks fail | None |
| `kasandbox.org` | Runs the programming projects | Programming check fails | None |
| `ajax.googleapis.com` | jQuery for the jQuery lessons (29 lessons) and the Pixar educator guide | jQuery code does not run | No websites: only Google's hosted JavaScript libraries |
| `upload.wikimedia.org` | Pictures in some jQuery lessons | 5 lessons show a broken picture | Every file on Wikimedia Commons and Wikipedia, by direct address. Commons includes explicit images. No wiki pages or search |
| `ka-perseus-images.s3.amazonaws.com` | Images in older content (seen in the Pixar educator guide) | Broken images there | None: one storage bucket |
| `ka-perseus-graphie.s3.amazonaws.com` | Older graphs; named in the site's code, no page tested needed it | No effect seen | None: one storage bucket |
| `ka-cs-scratchpad-audio.s3.amazonaws.com` | Programming audio; named in Khan Academy's allow-list help article, no page tested needed it | No effect seen | None: one storage bucket |

`s3.amazonaws.com` itself and other buckets stay blocked, as do
`en.wikipedia.org` and `commons.wikimedia.org`. Removing the
`upload.wikimedia.org` line costs only those pictures; the lessons' code still
runs.

`khanacademy.org` includes user-written programs, games among them, at
`/computer-programming`. A DNS list cannot separate them from lessons.

## Compared with other sources

AdGuard Home has no Khan Academy service (139 services in 0.107.79), and none
is in its online registry.

| Source | Says | Measured here |
|---|---|---|
| Khan Academy's allow-list article (search summaries only) | `khanacademy.org`, `kastatic.org`, `kasandbox.org`, the audio S3 bucket, `youtube.com`, `googlevideo.com`, `cookielaw.org` | The first four agree. The YouTube domains are not needed; the cookie banner is now TrustArc and not needed |
| [K12USA filter guide](https://www.k12usa.com/docs/allow-khan-academy-videos-while-keeping-youtube-blocked/) (2025-11) | The Khan domains, the S3 bucket, `youtube-nocookie.com` | `youtube-nocookie.com` is not needed; with `googlevideo.com` it lets any video play when embedded |
| [MikroTik forum](https://forum.mikrotik.com/viewtopic.php?t=159037) (2020) | The Khan domains and `youtube-nocookie.com` | Same |
| [v2fly](https://github.com/v2fly/domain-list-community) | `khanacademy.org`, `kastatic.org` | Misses `kasandbox.org`, so programming breaks |

No source found lists `ajax.googleapis.com` or `upload.wikimedia.org`. Both
matter only to the jQuery lessons.

## The rule

```
*$ctag=user_child,denyallow=ajax.googleapis.com|ka-cs-scratchpad-audio.s3.amazonaws.com|ka-perseus-graphie.s3.amazonaws.com|ka-perseus-images.s3.amazonaws.com|kasandbox.org|kastatic.org|khanacademy.org|upload.wikimedia.org,dnstype=~CNAME
```

`lab/rules.py` builds the line from `domains.txt`. It applies to devices with
AdGuard's `user_child` tag.

Measured with `lab/rule_forms.py`:

| Rule form | Unlisted names | Listed name behind a CDN CNAME | Safe search, Reddit block, ad list on listed names |
|---|---|---|---|
| `/.*/` plus `@@\|\|domain^` exceptions | blocked | works | all switched off |
| `*$denyallow=...` | blocked | **blocked** | kept |
| `*$denyallow=...,dnstype=~CNAME` | blocked | works | kept |

Every Khan Academy name resolves through a Fastly CNAME, so the second form
would break the site.

## Programming lessons

The seven tracks (JavaScript, HTML/CSS, HTML/JS, jQuery, SQL, games and
visualizations, natural simulations) work with the list. `lab/scan_programming.py`
loaded all 279 talk-throughs, challenges and projects and collected what their
code loads from outside Khan Academy: jQuery from `ajax.googleapis.com` and
pictures from `upload.wikimedia.org`. Both are listed. Other outside addresses
in lesson code (Wikipedia, GitHub gists, Google, YouTube) are links to click,
and stay blocked.

A sample of 54 pages is checked by doing the thing: a talk-through must narrate
and type its code; on a challenge or project, a typed program must run.

The picture in "The changing caterpillar" is broken with or without the list:
Wikimedia refuses that image address.

## YouTube

**Videos play without `youtube.com` or any other YouTube domain.** The page
loads YouTube's player script from `www.youtube.com`; when that fails, Khan
Academy switches to its own player and streams from `cdn.kastatic.org`.

- Checked on 48 video pages. All played; 3 needed a second try, and the run
  with everything allowed had the same kind of failure.
- 1280 px in the test video, against 854 px from the YouTube embed. Seek bar,
  English captions and the transcript tab are present.
- With `www.youtube.com` allowed, the YouTube player is used again.

Allowing the YouTube player without `youtube.com` would open the whole of
YouTube to embeds (`lab/youtube_probe.py`):

| Allowed besides Khan Academy | The first YouTube upload, unrelated to Khan Academy |
|---|---|
| nothing | does not play |
| `www.youtube-nocookie.com`, `googlevideo.com` | plays when embedded in a page |
| same, embed address typed into the address bar | error 153, does not play |

## What does not work

| What | Scope seen | Fix, and its cost |
|---|---|---|
| Hand-placed `youtube.com` embeds in articles show an empty box | 2 of 41 articles: AP Calculus prerequisites, NASA "geocentric universe" | Allow `www.youtube.com`: opens YouTube (restricted mode) |
| The Pixar educator guide uses a substitute font | 1 page | Add `fonts.googleapis.com` and `fonts.gstatic.com` |
| Screen-reader speech text for math is not loaded | Math pages | Add `cdn.jsdelivr.net`: a general CDN that serves any npm package or GitHub repository |
| No cookie banner | All pages | Not needed |

## Left out

| Hosts | Used for | Effect |
|---|---|---|
| `www.youtube.com` | Player script | Khan Academy's own player is used |
| `www.youtube-nocookie.com`, `*.googlevideo.com`, `i.ytimg.com`, `yt3.ggpht.com`, `jnn-pa.googleapis.com`, `fonts.gstatic.com` | YouTube player, stream, thumbnails | None |
| `giving.gofundme.com`, `prod-whammy.content.classy.org`, `transcend-cdn.com`, `telemetry.transcend.io`, `*.stripe.com`, `m.stripe.network`, `*.mparticle.com`, `*.feroot.com`, `connect.facebook.net`, `ingress.us2.rum-ingress-coralogix.com` | Year-end donation widget | Khan Academy shows its own donation panel; it closes normally |
| `www.google.com`, `www.gstatic.com` | reCAPTCHA in that widget, YouTube player | None. `www.google.com` would open Google search |
| `www.googletagmanager.com`, `analytics.google.com`, `*.doubleclick.net` | Analytics and ads | None |
| `consent.trustarc.com` | Cookie banner | No banner |
| `teams.microsoft.com` | Script for the "share to Teams" button | That button was not tested |
| `cdn.jsdelivr.net`, `fonts.googleapis.com` | See "What does not work" | |
| `accounts.google.com` | Google sign-in button | Sign-in is out of scope |
| `content-autofill.googleapis.com` | The browser itself | None |

## How it was tested

| Step | Result |
|---|---|
| Everything allowed | 9/9 checks |
| `khanacademy.org` only | 0/9: the checks notice breakage |
| Keep set with the YouTube player domains | 9/9 |
| The three Khan Academy domains only | 9/9 |
| 107 pages from 24 course pages, everything allowed and the three domains | No broken images |
| Video with `www.youtube.com` added | YouTube player |
| Names resolved under the final list | As above |
| Drop `kasandbox.org`, drop `kastatic.org` | Fail |
| Without the two third-party entries, 5 runs in fresh profiles | 45/45 checks |
| Final list, 3 runs in fresh profiles | 27/27 checks |
| Final list, 54 programming pages | 54/54 |
| All 279 programming lessons scanned for outside addresses | See "Programming lessons" |
| Lesson pictures with and without `upload.wikimedia.org` | 5 lessons need it |
| Rule forms against a fake upstream | Table above |
| Isolation and leak test | All held |

No "unsure" host was needed, so there was nothing to bisect. The 107-page crawl
used the three Khan Academy domains; the other entries only add to it.

## Unexplained

Twice during the work, the first page load of a fresh lab session failed to
reach `www.khanacademy.org`, which is on the list. 30 fresh resolvers and 20
fresh browser sessions did not reproduce it. The verdict was not recorded at
the time; `lab/proxy.py` records the verdict and error.

## Not covered

- Signed-in use: accounts, progress, classes, Khanmigo.
- The Khan Academy mobile apps, which may not have the same video fallback.
- Other browsers. Only desktop Chromium was tested.
- A real device behind AdGuard. In the lab a blocked name reaches the browser
  as a refused proxy connection, not as a `0.0.0.0` DNS answer.
- A sample of the site, not all of it.
