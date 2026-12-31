# Site lists

What each site needs to work when everything else is blocked. A profile names the
folders it opens in `only`. The first line of `domains.txt` is the site's name;
then one domain per line, each including its subdomains.

| Site | State |
|---|---|
| [Khan Academy](khanacademy/) | Tested, signed out |
| [IEW](iew/) | Tested, signed in; Toolbox front page only |
| [Wikipedia](wikipedia/) | Tested, signed out |
| [Google Drive, Docs, Sheets, Slides](google-drive/) | Tested, signed in: a document and a sheet made, edited and saved, a file uploaded and opened; the Drive app on Android |
| [Google Search](google-search/) | Tested, signed in: results, with Google's AI answers; safe search locked |
| [Zoom](zoom/) | Tested in the Android app, no account, in Zoom's test meeting. In the browser: up to the last Join button |
| [Connection and clock checks](device-basics/) | From published sources. Not a site: what devices look up to see if there is internet and what time it is |
| [Gmail](gmail/) | Tested in the Android app: reading, sending, an attachment |

`storage.googleapis.com`, part of `googleapis.com`, serves any public file or
page in Google Cloud Storage to someone who knows the address.

## Not tested

- Being in a Zoom meeting in the browser.
- The Docs and Sheets apps.
- iPhones and iPads.
