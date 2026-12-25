# Study mode

Everything is blocked except the sites here. `study-mode.txt` is the combined
list and `study-mode-rule.txt` the AdGuard Home rule, for devices with the
`user_child` tag. `study-mode.json` is what the app shows. All three are generated: edit a site's `domains.txt`, then run
`lab/study.py`.

| Site | State |
|---|---|
| [Khan Academy](khanacademy/) | Tested, signed out |
| [IEW](iew/) | Tested, signed in; Toolbox front page only |
| [Wikipedia](wikipedia/) | Tested, signed out |
| [Google Drive, Docs, Sheets, Slides](google-drive/) | Public sample files open, signed out |
| [Google Search](google-search/) | Home page opens, safe search locked |
| [Zoom](zoom/) | Joining by ID, no account: pages open up to the last Join button |
| [Gmail](gmail/) | From published sources; the sign-in page opens |

`storage.googleapis.com`, part of `googleapis.com`, serves any public file or
page in Google Cloud Storage to someone who knows the address.

## Not tested

- Gmail signed in: reading, sending, attachments.
- Editing and saving a Doc or Sheet; uploading to Drive.
- Google's results page. Google challenged the automated browser.
- Being in a Zoom meeting, in the browser or the app.
- Phone and tablet apps.
