# Site Recorder

Finds out which domains a site or an app uses, to make an allowed service of them.

```mermaid
flowchart LR
    E["Chrome extension<br/>records the tabs you choose"] -->|khan-academy.json| S["sort.py<br/>on a computer"]
    A["Android: PCAPdroid"] -->|CSV| S
    I["iPhone, iPad:<br/>App Privacy Report"] -->|NDJSON| S
    S -->|list to edit| L["one domain per line"] -->|"loaded under Allowed"| P["Parental Controls"]
```

None of the parts talks to another. Each writes a file that the next one reads.

## The extension

For Chrome on Linux, Mac and Windows.

1. Download the newest `site-recorder-....zip` from the
   [releases](https://github.com/faisal-shah/parental-controls/releases) and unpack it where it
   can stay. In a copy of this repository it is the folder `recorder/extension`.
2. Open `chrome://extensions`, switch on *Developer mode*, choose *Load unpacked* and that folder.
3. Pin it, to see its button.

Chrome goes on reading the folder. For a new version, put its files in the same folder and tap
the round arrow on the extension's card. From another folder it is a new extension, without the
recordings.

To record a site:

1. Open the site, tap the button, give the recording a name, and tap *Record this tab*. The
   page loads again, past the cache.
2. Use the site: sign in, play a video, do an exercise. The number on the button is that of
   the domains so far. Tabs that the site opens are recorded too; other tabs are not.
3. *Pause* and *Continue in this tab* as often as you like, over days. Closing the tab or
   Chrome pauses it.
4. *Done, save file* puts the file in the downloads. The recording stays until you delete it.

Record on a device whose profile blocks little. What is blocked there counts as failed.

### What it keeps

For each domain, in the browser and in the file:

| Field | |
|---|---|
| `domain` | |
| `by` | The sites that asked for it |
| `kinds` | `page`, `frame`, `script`, `style`, `font`, `image`, `media`, `data`, `websocket`, `ping`, ... |
| `times` | |
| `background` | How many of those came from a site's background program (a service worker). They have no tab, and are taken for the recording's when they come from a site that it has open |
| `errors` | How often it failed, by Chrome's name for the error. What a page itself cancels does not count |
| `first`, `last` | |

It keeps no addresses of pages, and nothing of what is in them. Chrome warns that it can read
and change all sites, because it cannot see any request without that permission.

### What it does not see

- Video calls (WebRTC), and anything outside Chrome, such as the Zoom app.
- What was not used. A quiz that nobody opened is not in the list.
- What a site's background program kept from an earlier visit and does not ask for again.

## Phones and tablets

| | |
|---|---|
| Android | [PCAPdroid](https://emanuele-f.github.io/PCAPdroid/): choose the app, start, use the app, stop, and export the connections as CSV |
| iPhone, iPad | Settings > Privacy & Security > App Privacy Report. Switch it on, use the app, and save the activity from the share button. It covers seven days |

Both name every app they saw: pick one with `--app`. A connection that shows only an address
cannot be allowed or blocked by a list of domains. `sort.py` says how many there were.

## Sorting

```sh
recorder/sort.py ~/Downloads/khan-academy.json                    # show them
recorder/sort.py ~/Downloads/khan-academy.json --save khan.txt    # and write a list
recorder/sort.py laptop.json mac.json                             # several of one site
recorder/sort.py PCAPdroid.csv --app Zoom
```

It needs [`uv`](https://docs.astral.sh/uv/). It fetches AdGuard's ad list, once a week.

| Group | In the list |
|---|---|
| The site's own: the domain that was open when *Record* was tapped, or `--site` | On |
| Asked for by the site | Off, to decide |
| The same, but opens more than this site, as `shared.txt` says | Off, to decide |
| Other sites opened in the tab, to sign in or by a link | Off, to decide |
| Failed every time. If the site worked, it does not need them | Off |
| On AdGuard's ad list. They stay blocked even when a list allows them | Left out |
| Asked for only by those other sites or by ads | Left out |

*Off* is a `#` in front: take it away to allow the domain, and delete what you do not want.
Then load the file in the app under *Profiles* > *Allowed*, *Add a service*. For a service that
comes with the app, make a folder in [`sites/`](../sites/README.md) of it.

A recording shows what a site asks for, not what it needs. Allow the fewest that seem needed,
put a device on a profile with only this service, and use the site.
