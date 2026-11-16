# Operations

How the service is run once it is deployed. It is not deployed yet, so every Netlify command and screen on this page is taken from Netlify's documentation (checked 2026-11-16) and has not been run against a real project. Each one is marked **not yet exercised**.

## What is logged

The functions write one JSON line per event with `console.log`. Netlify collects it in the function log.

| Event | Fields | When |
|---|---|---|
| `secret_created` | `route`, `status`, `idTag`, `ttl` | A secret was stored |
| `secret_revealed` | `route`, `status`, `idTag` | A secret was read and deleted |
| `request_refused` | `route`, `code` | A request was refused: wrong shape, too large, not found, cross-site, intake closed |
| `request_failed` | `route`, `code`, `errorName` | Something unexpected threw |
| `delete_failed` | `route`, `idTag`, `errorName` | A secret was read but its ciphertext could not be deleted |
| `sweep_done` | `route`, `stored`, `deleted`, `skipped`, `intake` | The hourly sweep finished |
| `sweep_failed` | `route`, `errorName` | The sweep threw |

`idTag` is the first 8 hex characters of SHA-256 of the id. It links a secret's create event to its reveal event. It cannot be turned back into the id and cannot be used to request the secret.

## What is deliberately not logged

- The plaintext and the key. The server never has them.
- The ciphertext and the IV.
- The id, in full or in part.
- The client address, the user agent or any other request header.
- Request bodies and the text of exceptions.

The logger in [src/server/log.js](../src/server/log.js) enforces this by writing only fields on a fixed list. Check SC-15 in [reports/security-checks.md](../reports/security-checks.md) tries to get a ciphertext, an id and an address into a log line and fails.

Outside this repository's control: Netlify keeps its own record of each request for its dashboards. The reveal endpoint takes the id in a POST body, not in the URL, so a record of request URLs would not contain ids. What Netlify stores beyond that has not been inspected.

Retention: Netlify's documentation says function logs are kept for at least 24 hours, longer on some plans. Nothing here extends that.

## What to watch

No monitoring is set up. This is what would be worth watching, and the signal for each.

| Signal | Source | It may mean |
|---|---|---|
| `sweep_done.stored` climbing run after run | Function log | Someone is filling storage (T15) |
| `sweep_done.intake` is `full` | Function log | The storage cap closed intake |
| `sweep_done.skipped` above zero for several runs | Function log | The sweep cannot keep up with expired data |
| Many `request_refused` with `not_found` on `reveal` | Function log | Id guessing (T20), or a broken client |
| Many `request_refused` with `invalid_request` or `payload_too_large` | Function log | Probing of the create endpoint (T16) |
| Any `request_failed`, `delete_failed` or `sweep_failed` | Function log | A bug or a store outage |
| 429 responses | Netlify observability | The rate limit is working, or a real user is hitting it |
| Usage against the plan's limit | Netlify billing page | Quota burn (T19) |
| `security.txt` expiry date | SC-19 fails in CI on the day it passes | The file needs a new date |

On the free plan there is no log drain, so this is a manual look at the dashboard, not an alert.

## Taking it down fast

Three levels, mildest first. All **not yet exercised**.

**1. Stop new secrets, keep existing ones readable.** Set the intake flag with the Netlify CLI from the linked project folder:

```sh
netlify blobs:set secrets meta/intake closed
```

The create function reads this flag on every request and answers 503 while it says `closed`. The reveal function ignores it, so people holding links can still read them. The sweep never clears a `closed` flag. To reopen:

```sh
netlify blobs:delete secrets meta/intake
```

The logic is covered by SC-16 and `test/handlers.test.js` against the in-memory store. That the CLI writes to the same store the functions read has not been confirmed.

**2. Stop serving the application.** Publish an earlier deploy from the Deploys page in the Netlify UI, or deploy a build with the functions removed. Both leave stored ciphertexts in place until they expire.

**3. Remove everything.** Delete the project in the Netlify UI. Whether that also deletes the site-wide Blobs store has not been checked. If it matters, empty the store first by listing it with `netlify blobs:list secrets` and deleting the keys.

The storage cap is the automatic version of level 1: when the hourly sweep counts more unread secrets than the cap in `src/server/store.js`, it sets the flag to `full` and clears it again once the count drops.

## If a vulnerability is reported

1. Reports arrive through GitHub private vulnerability reporting ([SECURITY.md](../SECURITY.md)).
2. If secrets could be exposed, close intake (level 1) first.
3. Reproduce it as a failing test, fix it, and let the fix ride through the same checks as any change.
4. Deploy, run `node scripts/live-check.mjs <url>`, reopen intake.
5. Stored secrets cannot be rotated or recovered by the operator. They expire by themselves, within the longest lifetime the create form offers.

## Routine upkeep

| Task | How |
|---|---|
| Dependency advisories | `npm run audit:deps`, also run in CI on every push |
| Dependency updates | Change the exact version in `package.json`, run `npm install`, run `node demo.mjs`, commit the lockfile |
| Action updates | Look up the new tag's commit with `gh api repos/<owner>/<repo>/git/ref/tags/<tag>` and replace the SHA and the version comment |
| `security.txt` expiry | Move the `Expires` date forward before it passes. SC-19 fails on that day |
| Scanner versions | Version and SHA-256 are at the top of `.github/workflows/ci.yml` |

There are no server-side keys, passwords or tokens in this project to rotate. The functions use the store through credentials Netlify injects at run time.
