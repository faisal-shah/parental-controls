# IEW course streaming: what "works" means

A domain list passes only if every item passes in a fresh browser profile.
The automated form is `lab/sites/iew.py`; the account comes from `IEW_USER` and
`IEW_PASS` in the environment.

| # | Item | Passes when |
|---|---|---|
| 1 | Sign in | The form at `iew.com/auth/login` leads to the dashboard. |
| 2 | Video library | Video Streams lists the account's videos. |
| 3 | Play a video | The first video plays 10 s with a picture, then plays on after a seek to 60%. |
| 4 | Play another level | The same for the last video in the list. |
| 5 | Files | A PDF and an audio file from the Files page arrive. |
| 6 | Toolbox | `iew.com/toolbox` shows the Toolbox welcome page, no broken images. |

## Out of scope

Signing in to the Toolbox (separate accounts), shopping, checkout, live chat,
changing account settings.
