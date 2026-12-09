# CleanByte cloud scanner

A small program that runs **inside your own Google Cloud project**. Every 5 minutes it checks what changed in your
Google Drive, and once a day it reads everything again. It works out which files look like digital waste (exact
duplicates, leftover copies, files not opened in 3+ years, empty files, files shared with anyone who has the link,
large media to review) and sends the results to CleanByte **locked**, so CleanByte cannot read them. Only people in
your company who hold the right department key can open them, in the CleanByte dashboard.

The scanner only reads and suggests. It cannot move, change or delete anything. Every clean-up is approved by a person
in the dashboard, with a 2FA code, and can be undone for 30 days.

## What it reads

- **File properties** from Google Drive: name, folder, size, dates, owner, sharing setting and the file's fingerprint
  (MD5, which Google keeps for each file). **Never what is inside your files.**
- Your **user directory**: which accounts are active, suspended or deleted (files of people who left go to the
  "Former staff" group).

It reads each person's own files as that person, and shared drives as the admin account you choose: the shared drives
listed in the department map (only those), or, when the map lists none, every shared drive that admin account is a
member of (add the admin account to each shared drive you want checked), through domain-wide delegation with exactly these two read-only scopes:

```
https://www.googleapis.com/auth/drive.metadata.readonly
https://www.googleapis.com/auth/admin.directory.user.readonly
```

With these scopes it is not possible to open file contents, change files, change sharing or change users.

If Google refuses to read one person's Drive (for example they have no Drive licence), that person is skipped for the
run, their files stay as last seen, and the log gives the number of people skipped (no names). Problems with the
directory, the admin account or shared drives stop the run (exit code 3). Short-lived Google errors (too many requests,
server errors) are retried a few times and stop the run (exit code 3) if they continue.

## What it sends to CleanByte

- Scan results per department, each **locked with that department's public key** and signed by the scanner.
  CleanByte stores locked blobs and item names such as `scan-google/dept:finance/b:0110`; it cannot read them.
- One company status item (counts only: files, bytes, waste per group, time of the last check), locked with your
  company key.
- Nothing else. No file names, folder names or email addresses ever leave your project unlocked.

The department map (which person belongs to which department) is made by an Admin in the CleanByte dashboard,
**signed by that Admin** and sealed to this scanner, so CleanByte can neither read nor change it. The scanner checks the
Admin's signature against the fingerprint in its own setup, never accepts an older map than one it has used, and only
locks results with keys the Admin approved in that map. If a department key changes, results for that department wait
until an Admin refreshes the scanner map (the log says "New key not yet approved; ask an Admin to refresh the scanner
map").

## What stays in your project

The scanner's working state (the file list, folder names, owners and Google's change tokens) is kept in a Cloud
Storage bucket in your project (`CB_STATE_BUCKET`). It is never sent to CleanByte. It is split into many small
objects (`state/meta.json`, one object per scan chunk of up to 2,000 files under `state/files/`, 64 folder objects under
`state/folders/`); a check rewrites only the objects that changed. A check never does the full pass itself: until the first full pass
has finished (or when the admin account's Drive changes token has expired) a check logs why and does nothing, and the
daily full job builds the state; when one person's changes token has expired, the check reads only that person's
Drive again. `lease.json` makes sure only one run works at a time,
and `ledger.json` remembers the newest department map used and recent calls to CleanByte.

**Practical limits.** Each run works out the findings for all files again, in memory: plan about 5 GB of memory per
million files (measured: about 0.9 GB for 200,000 files; Cloud Run jobs allow up to 32 GiB, so about 5 million files at most per scanner, 3 million with room to spare) and allow the daily full pass up to
24 hours. A check reads only the changes since the last run but still recalculates everything, so very large domains
(several million files) need a larger job (memory and CPU) and may take more than 5 minutes per check; a run that finds
another run still working simply does nothing. For large domains set `NODE_OPTIONS=--max-old-space-size=<MB>` on the jobs (about
75% of the job memory), because Node limits its own memory otherwise.

## Setup values

| Name | What it is | Secret? |
| --- | --- | --- |
| `CB_COMPANY_ID` | Your company id in CleanByte | no |
| `CB_SCANNER_TOKEN` | The scanner token shown once when an Admin adds the scanner in CleanByte | **yes** |
| `CB_SCANNER_KEYS` | The scanner keys bundle (its two private keys, JSON) shown once when an Admin creates the scanner in CleanByte | **yes** |
| `CB_SCANNER_SIGNING_KEY`, `CB_SCANNER_SEAL_KEY` | Instead of `CB_SCANNER_KEYS` only: the two private keys separately (from `scripts/make-keys.js`) | **yes** |
| `CB_GOOGLE_SA_KEY` | Optional, only if keyless sign-in is not possible: a service account key (JSON) | **yes** |
| `CB_SERVICE_ACCOUNT` | Optional: the job's service account email (found automatically on Cloud Run) | no |
| `CB_SUPABASE_URL` | CleanByte's server address | no |
| `CB_PUBLISHABLE_KEY` | CleanByte's public (publishable) key | no |
| `CB_ADMIN_EMAIL` | A Workspace admin account the scanner acts as for the directory and shared drives | no |
| `CB_ADMIN_SIGN_FPR` | The fingerprint of the CleanByte Admin's signing key (shown in CleanByte, People and roles) | no |
| `CB_STATE_BUCKET` | The Cloud Storage bucket for the scanner's state | no |
| `CB_ROOT_FOLDER` | Optional. Only scan this one folder in the admin's Drive (used for tests) | no |
| `CB_SOURCES` | Optional. Which storage to check: `google` (default), `dropbox`, or `google,dropbox` | no |
| `CB_DROPBOX_TOKEN` | Needed when `CB_SOURCES` includes `dropbox`: the Dropbox key shown once on the CleanByte setup page | **yes** |
| `CB_DROPBOX_APP_KEY` | Optional. CleanByte's public Dropbox app key (default `qnbnigdw7zmdijx`) | no |
| `CB_DROPBOX_ROOT` | Optional. Only scan this Dropbox folder, starting with `/` (for example `/CleanByte test folder`); empty = the whole Dropbox | no |

Secrets can be passed as environment variables from Secret Manager (recommended in Cloud Run), or as
`sm://projects/<project>/secrets/<name>/versions/latest`, which the scanner reads itself. Secret values are never
logged.

## Deploy (Google Cloud)

Use a region close to you (for EU companies, `europe-west3`, Frankfurt). Commands are for Cloud Shell.

Get the code first: `git clone https://github.com/rashedkalantar/cleanbyte-scanner && cd cleanbyte-scanner`.

1. **Turn on the APIs**:
   `gcloud services enable drive.googleapis.com admin.googleapis.com iamcredentials.googleapis.com run.googleapis.com cloudscheduler.googleapis.com secretmanager.googleapis.com cloudbuild.googleapis.com storage.googleapis.com artifactregistry.googleapis.com`
2. **Service account, keyless (recommended)**: `gcloud iam service-accounts create cleanbyte-scanner`, then let it sign
   its own delegation requests (no key file exists anywhere):
   `gcloud iam service-accounts add-iam-policy-binding cleanbyte-scanner@<project>.iam.gserviceaccount.com --member serviceAccount:cleanbyte-scanner@<project>.iam.gserviceaccount.com --role roles/iam.serviceAccountTokenCreator`
   (also turn on `iamcredentials.googleapis.com`). The scanner signs each delegation request through the IAM
   Credentials API with the job's own identity and exchanges it for a short-lived, read-only token.
   **Fallback, only if keyless is not possible:** create a key
   (`gcloud iam service-accounts keys create sa.json --iam-account cleanbyte-scanner@<project>.iam.gserviceaccount.com`),
   store it as the secret `cb-google-sa-key` (`CB_GOOGLE_SA_KEY`), delete `sa.json`, and replace the key at least
   every 90 days (create a new key, update the secret, delete the old key). Many organisations block key creation by
   policy; keyless avoids that.
3. **Domain-wide delegation** (Google Workspace Admin console, a super admin): Security > Access and data control >
   API controls > Manage domain-wide delegation > Add new. Client ID: the service account's numeric client ID.
   Scopes: exactly the two scopes above, separated by a comma.
4. **State bucket**: `gcloud storage buckets create gs://<bucket> --location <region> --uniform-bucket-level-access --public-access-prevention`
   and give the service account access to it only: `roles/storage.objectAdmin` on that bucket.
5. **Scanner token and keys**: a CleanByte Admin creates the scanner on the CleanByte setup page (step 3). The page
   makes the token and the scanner's two key pairs in the Admin's browser and shows the token and the keys bundle
   once; CleanByte keeps only the token's fingerprint and the public keys. Store them as secrets without leaving them in
   the shell history: `gcloud secrets create cb-scanner-token --data-file=-` and
   `gcloud secrets create cb-scanner-keys --data-file=-` (paste the value, press Enter, then Ctrl+D). Give the service
   account `roles/secretmanager.secretAccessor` on these secrets only. A new token later (Replace token in CleanByte):
   `gcloud secrets versions add cb-scanner-token --data-file=-`; the old token stops working when the scanner first
   uses the new one, and one hour after the replacement at the latest (so store the new token within the hour).
6. **Build**: `gcloud builds submit --tag <region>-docker.pkg.dev/<project>/<repo>/cleanbyte-scanner .`
7. **Two Cloud Run jobs**, both running as the service account, with the setup values as environment variables and the
   secrets mounted from Secret Manager:
   - `cleanbyte-scanner-check`: arguments `check`, task timeout **15 minutes**, max retries 0.
   - `cleanbyte-scanner-full`: arguments `full`, task timeout **24 hours**, max retries 0.
   Example (the CleanByte setup page shows it with your values filled in): `gcloud run jobs create cleanbyte-scanner-check --image <image> --args check --task-timeout 15m --max-retries 0 --service-account cleanbyte-scanner@<project>.iam.gserviceaccount.com --region <region> --set-env-vars ... --set-secrets CB_SCANNER_TOKEN=cb-scanner-token:latest,CB_SCANNER_KEYS=cb-scanner-keys:latest`
8. **Schedule** with Cloud Scheduler (calling each job's `run` endpoint as a service account allowed to run jobs):
   - check: every 5 minutes, `*/5 * * * *`
   - full: daily at 03:00, `0 3 * * *`, in your time zone.
   After setting up, run the full job once by hand (`gcloud run jobs execute cleanbyte-scanner-full`): checks wait
   for the first full pass. Only one run works at a time (a lease in the state bucket, renewed while it runs): a check
   that finds another run still working does nothing; a check holds its lease for 6 minutes at a time, so a check
   stopped by its timeout blocks the next checks for a few minutes only; the full pass takes over from a running check
   (that check stops without saving, exit code 5), and waits a few minutes for another full pass, then gives up until
   the next day. The state is only
   advanced when CleanByte accepted every write; a refused run changes nothing and the next run catches up.

9. **Approve**: every run starts its log with `Scanner key fingerprint: XXXX XXXX XXXX XXXX`. The CleanByte Admin compares
   it with the fingerprint shown in CleanByte (setup step 6, or People and roles > Scanners) and approves the scanner
   only if they match. Until then CleanByte readers refuse its results.

The scanner calls CleanByte at most 55 times in any 10 minutes (CleanByte allows 60) and waits by itself when needed.

## Dropbox (optional)

The scanner can also check **one Dropbox account**, every 5 minutes like Google Drive. It uses only Dropbox's
read-only permissions `account_info.read files.metadata.read sharing.read`: it reads file properties (name, folder,
size, dates and Dropbox's content fingerprint) and shared links, **never what is inside files**, and cannot change,
move or delete anything. Results are locked and sent exactly like Google's (`scan-dropbox/...`), and its working state
is kept in the same bucket under `dropbox/`.

1. In CleanByte, on the scanner setup page, an Admin presses **Connect Dropbox for the scanner** and signs in to the
   Dropbox account. The page shows the Dropbox key (a long-lasting, read-only key) **once**; CleanByte never stores it
   and never receives it.
2. Store it as a secret straight from the clipboard, in your own PowerShell on the same computer (Google's `gcloud`
   tool installed and signed in with `gcloud auth login`): copy the command, paste it, do not press Enter yet, press
   Copy next to the key, then press Enter:
   `Get-Clipboard | gcloud secrets create cb-dropbox-token --data-file=- --project <project>`
   Then copy something else, so the key does not stay on the clipboard, and delete it from Windows clipboard history
   (Win+V) if that is on. Press Done on the setup page only after this worked.
3. In Cloud Shell, let the scanner read it (this secret only):
   `gcloud secrets add-iam-policy-binding cb-dropbox-token --project <project> --member serviceAccount:cleanbyte-scanner@<project>.iam.gserviceaccount.com --role roles/secretmanager.secretAccessor`
4. In Cloud Shell (bash keeps the quoting below intact), turn Dropbox on in **both** jobs (the `^;^` tells gcloud to split the values at `;`, because `CB_SOURCES` holds a
   comma):
   `gcloud run jobs update <job> --project <project> --region <region> --update-env-vars "^;^CB_SOURCES=google,dropbox;CB_DROPBOX_ROOT=/CleanByte test folder" --update-secrets CB_DROPBOX_TOKEN=cb-dropbox-token:latest`
   Leave out `;CB_DROPBOX_ROOT=...` to check the whole Dropbox.
5. Run the full job once by hand: checks wait for the first full pass, for Dropbox as for Google.

Each run checks Google first, then Dropbox. If one fails, the other still runs and the run ends with the first
failure's exit code (Dropbox problems, such as a key Dropbox no longer accepts, use exit code 3). To stop checking
Dropbox: set `CB_SOURCES=google` on both jobs, delete the secret `cb-dropbox-token`, and remove CleanByte from the
Dropbox account's connected apps (Dropbox settings > Connected apps), which also ends the key. Do the same for an old
connection when you connect Dropbox again to make a new key. Removing it also signs out the dashboard's own Dropbox
connection (it is the same Dropbox app); connect Dropbox again in the dashboard afterwards.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Done, or nothing to do (another run was still working, or a check is waiting for the first or next full pass) |
| 1 | Unexpected problem (see the log) |
| 2 | Setup problem (a missing or malformed setup value) |
| 3 | Google or Dropbox problem (delegation, scopes, API turned off, folder not found, Dropbox key refused) |
| 4 | CleanByte refused (token revoked, scanner map not valid, a write refused). Nothing new was saved. |
| 5 | Stopped part-way because another run took over (its lease had expired, for example after a very long pause). Nothing was saved; the next run catches up. If it happens often, give the jobs more memory or CPU. |

## When your CleanByte Admin changes

The scanner only accepts a department map signed by the Admin whose signing-key fingerprint is in `CB_ADMIN_SIGN_FPR`.
When another Admin takes over:
1. The new Admin reads their own signing-key fingerprint in CleanByte (People and roles) and gives it to you, in person
   or on a call (not only by email), so you know it is really theirs.
2. Update `CB_ADMIN_SIGN_FPR` on both Cloud Run jobs (`gcloud run jobs update <job> --update-env-vars CB_ADMIN_SIGN_FPR=...`).
3. The new Admin then publishes a fresh scanner map from CleanByte. Until then the scanner refuses the old Admin's
   newer maps and keeps nothing new (exit code 4, "not signed by the Admin set up for this scanner").

## How to remove it

1. In CleanByte, People and roles: revoke the scanner (needs your 2FA code). Its token stops working at once.
2. In the Workspace Admin console: delete the domain-wide delegation entry for the service account.
3. In Google Cloud: delete the two Cloud Scheduler jobs, the two Cloud Run jobs, the secrets, the state bucket and the
   service account (this also deletes its keys).

## For developers

- `npm ci` then `npm test` (tests use fakes: no network, no Google, no CleanByte).
- `shared/` holds copies of the dashboard's locking and scan code (`cbcrypto.js`, `wordlist.js`, `keyring.js`,
  `scanmodel.js`, `scannermap.js`). They must stay byte-identical: `node scripts/copy-shared.js`; a test checks it.

## Licence

PolyForm Internal Use License 1.0.0 (see `LICENSE.md`): you may read this code, build it and run it inside your own organisation to use CleanByte. You may not redistribute it or build other products from it. Questions: legal@cleanbyte.com.
