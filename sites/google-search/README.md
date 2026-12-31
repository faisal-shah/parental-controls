# Google Search

Checked 2026-12-25 on the combined list, signed out. `google.com` and
`www.google.com` open the home page and both resolve to
`forcesafesearch.google.com`. Google answered the first automated search with
its "unusual traffic" check, so the results page was checked on
2026-12-31 on an Android tablet, signed in, on the profile *Study*: results, their
pictures and AI Overview appear.

| Entry | Why | Also opens |
|---|---|---|
| `www.google.com` | Search and Images; reCAPTCHA for Zoom's browser client; `drive.google.com` when signed out | AI Mode and Google's other pages under that name; DNS cannot separate them |

Picture thumbnails come from `gstatic.com` (Gmail list). A result opens only if
its site is on the list. YouTube, Gemini, Translate and Play, which have their
own names, stay blocked.

`google.com` is not an entry, because an entry includes its subdomains and would
open all of Google. `lab/rules.py` adds a rule for that one name instead.
