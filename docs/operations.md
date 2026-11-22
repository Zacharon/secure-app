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
| `sweep_done.intake` is `full` | Function log | The hourly intake threshold closed intake |
| `sweep_done.skipped` above zero for several runs | Function log | The sweep cannot keep up with expired data |
| Many `request_refused` with `not_found` on `reveal` | Function log | Id guessing (T20), wrong verifiers from mistyped links, or a broken client |
| Many `request_refused` with `invalid_request` or `payload_too_large` | Function log | Probing of the create endpoint (T16) |
| Any `request_failed`, `delete_failed` or `sweep_failed` | Function log | A bug or a store outage |
| 429 responses | Netlify observability | The rate limit is working, or a real user is hitting it |
| Usage against the plan's limit | Netlify billing page | Quota burn (T19) |
| `security.txt` expiry date | SC-19 fails in CI on the day it passes | The file needs a new date |

On the free plan there is no log drain, so this is a manual look at the dashboard, not an alert.

## Taking it down fast

Three levels, mildest first. All **not yet exercised**.

**1. Stop new secrets, keep existing ones readable.** Set the owner's switch with the Netlify CLI from the linked project folder:

```sh
netlify blobs:set secrets meta/closed yes
```

The create function reads this key on every request and answers 503 while it holds any value. The reveal function ignores it, so people holding links can still read them. The switch has its own key, `meta/closed`. The hourly sweep reads and writes only its own key, `meta/brake`, so it cannot undo the owner's switch, even when the two happen at the same moment. To reopen:

```sh
netlify blobs:delete secrets meta/closed
```

The logic, including the owner closing intake while a sweep is lifting the brake, is covered by SC-16 and `test/handlers.test.js` against the in-memory store. That the CLI writes to the same store the functions read has not been confirmed.

**2. Stop serving the application.** Deploy a build with the functions removed, or publish an earlier deploy from the Deploys page in the Netlify UI if it does not carry the flaw. Both leave stored ciphertexts in place until they expire. Earlier deploys stay reachable at their permalinks, with their functions, until they are deleted.

**3. Remove everything.** Delete the project in the Netlify UI. Whether that also deletes the site-wide Blobs store has not been checked. If it matters, empty the store first by listing it with `netlify blobs:list secrets` and deleting the keys.

**Purging junk.** If storage has been filled with junk, the brake stays set until a sweep's count (unexpired secret records plus expired keys it could not delete) is below the threshold. The count falls as sweeps delete expired junk, which can take several sweeps when the backlog is larger than one sweep deletes; a purge deletes selected secret records and can lower it sooner, while claim markers and keys whose delete failed still count. A sweep that fails before it reaches the brake, or whose delete of the brake fails, leaves the brake as it was; one that fails only in its last step, reading the intake status, has already changed it. Intake reopens when the brake is clear, unless the owner's switch is set. Expiry alone does not reopen it. Junk can be kept for up to the longest permitted unread lifetime (the README facts table gives it). To clear it sooner, delete stored secrets by expiry range. The ids carry their own expiry, so the key list is enough to choose:

```sh
netlify blobs:list secrets --json > keys.json
node scripts/purge.mjs --list keys.json --expires-after <ISO date>
node scripts/purge.mjs --list keys.json --expires-after <ISO date> --confirm
```

The first run prints the plan and deletes nothing. A purge also deletes real users' unread secrets in the range, so pick the range from when the abuse began, for example the 7-day lifetime created after a given hour. Claim markers are never deleted, so a secret already read stays read. The selection is tested (`test/handlers.test.js`); the CLI calls are **not yet exercised**, and the JSON shape of `blobs:list --json` has not been seen, so check the plan before confirming.

## The automatic intake threshold, and what it does not do

The sweep counts unexpired secret records, plus expired keys it had no time to delete in that run, once an hour. When the count is at or over the threshold in `src/server/store.js`, it sets `meta/brake` and the create function answers 503. When the count drops below (which, with a large expired backlog, can take several sweeps), it deletes `meta/brake`. That makes it an hourly intake threshold, not a bound on storage:

- Between two sweeps nothing stops new secrets, so storage overshoots the threshold by up to an hour of creates.
- A sweep that fails before it reaches the brake, or fails to set or delete it, leaves `meta/brake` as the previous sweep left it; one that fails only when it reads the intake status afterwards has already changed it.
- Expired secrets stay stored until a sweep deletes them, and one sweep deletes at most a fixed number per run. What a run could not delete counts toward the threshold, so a backlog of short-lived junk that outgrows the sweep closes intake instead of growing unseen.
- One patient client staying under the per-IP rate limit fills it on its own, and a handful of addresses fill it within an hour. The README facts table has both figures, computed from the code.
- Every deploy permalink is a separate domain for the rate limit, which aggregates by IP and domain on the free plan. That multiplies what one client can send.

## If a vulnerability is reported

1. Reports arrive through GitHub private vulnerability reporting ([SECURITY.md](../SECURITY.md)).
2. If secrets could be exposed, close intake (level 1) first.
3. Reproduce it as a failing test, fix it, and let the fix ride through the same checks as any change.
4. Deploy the fix.
5. **Delete every earlier deploy that carries the flaw**, from the Deploys page. Netlify keeps every deploy reachable at its own permalink, and an earlier production deploy runs its old functions against the production store. Until it is deleted, the flaw is still live there. Check with `node scripts/live-check.mjs <url> --previous <permalink of the old deploy>`: it reports FAIL if the old deploy's API still answers, and UNKNOWN otherwise, never a pass, so confirm the deletion by opening the permalink by hand ([deploy.md](deploy.md)).
6. Run `node scripts/live-check.mjs <url>`, reopen intake.
7. Stored secrets cannot be rotated or recovered by the operator. They expire by themselves, within the longest lifetime the create form offers.

## Routine upkeep

| Task | How |
|---|---|
| Dependency advisories | `npm run audit:deps`, also run in CI on every push |
| Dependency updates | Change the exact version in `package.json`, run `npm install`, run `node demo.mjs`, commit the lockfile |
| Action updates | Look up the new tag's commit with `gh api repos/<owner>/<repo>/git/ref/tags/<tag>` and replace the SHA and the version comment |
| `security.txt` expiry | Move the `Expires` date forward before it passes. SC-19 fails on that day |
| Scanner versions | Version and SHA-256 are at the top of `.github/workflows/ci.yml` |

There are no server-side keys, passwords or tokens in this project to rotate. The functions use the store through credentials Netlify injects at run time.
