# Google Drive, Docs, Sheets, Slides

Checked 2026-12-25 on the combined list, signed out, with Google's public sample
files: a Doc, a Sheet and a Slides file open and look the same as with
everything allowed. `drive.google.com/drive/my-drive` leads to the sign-in page.
Editing, uploading and printing need an account and were not tested.

| Entry | Why | Also opens |
|---|---|---|
| `drive.google.com` | Drive | Files anyone has shared publicly |
| `docs.google.com` | Docs, Sheets, Slides, Forms | Documents anyone has shared publicly |
| `sheets.google.com`, `slides.google.com` | Shortcuts | |
| `usercontent.google.com` | Downloads, uploads, pictures in files | Files other users uploaded |
| `googledrive.com` | In Google's list | |
| `workspace.google.com` | `drive.google.com` lands here when signed out | Google Workspace product pages and add-on store |

It also needs the Google Search list, because `drive.google.com` goes through
`www.google.com` when signed out, and the Gmail list: sign-in, `googleapis.com`, `gstatic.com`,
`googleusercontent.com`, `apis`, `contacts` and `clients6` under `google.com`.

Source: Google's
[firewall article](https://knowledge.workspace.google.com/admin/security/firewall-and-proxy-settings)
(2026-12-17).
