# Site lists

What each site needs to work when everything else is blocked. A profile names the
folders it opens in `only`. The first line of `domains.txt` is the site's name;
then one domain per line, each including its subdomains.

| Site | State |
|---|---|
| [Khan Academy](khanacademy/) | Tested, signed out |
| [IEW](iew/) | Tested, signed in; Toolbox front page only |
| [Wikipedia](wikipedia/) | Tested, signed out |
| [Google Drive, Docs, Sheets, Slides](google-drive/) | Public sample files open, signed out |
| [Google Search](google-search/) | Home page opens, safe search locked |
| [Zoom](zoom/) | Joining by ID, no account: pages open up to the last Join button |
| [Connection and clock checks](device-basics/) | From published sources. Not a site: what devices look up to see if there is internet and what time it is |
| [Gmail](gmail/) | From published sources; the sign-in page opens |

`storage.googleapis.com`, part of `googleapis.com`, serves any public file or
page in Google Cloud Storage to someone who knows the address.

## Not tested

- Gmail signed in: reading, sending, attachments.
- Editing and saving a Doc or Sheet; uploading to Drive.
- Google's results page. Google challenged the automated browser.
- Being in a Zoom meeting, in the browser or the app.
- Phone and tablet apps.
