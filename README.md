# Burn Note: a one-time secret link, with security designed in at each SDLC phase

Burn Note sends a password or a key as a link that can be opened once. The browser encrypts the secret, the server stores only ciphertext, and the key travels in the part of the link that browsers never send to a server.

It is a small application on purpose. Every security decision in it fits in one file and can be explained in a sentence, and each one has a check that tries to break it. It has not been deployed, so everything below about running it is design and local testing, not observed operation.

<!-- deployment-status: not-deployed -->
<!-- ci-status: not-run -->

| | |
|---|---|
| Live URL | **Not deployed yet.** Deploying is the owner's decision. The steps are in [docs/deploy.md](docs/deploy.md) |
| CI | The workflow in `.github/workflows/ci.yml` is **not yet run on GitHub**. Nothing has been pushed. The branch ruleset that would make it binding is a committed file, not applied |
| Who wrote it | The code and these documents were written by an AI agent under the owner's direction. See [DIRECTION.md](DIRECTION.md). The owner has not reviewed the code yet. An independent AI review from another vendor found defects, which were fixed and are logged in DIRECTION.md, section 4 |
| Data | Every secret, key and finding in the tests and fixtures is synthetic |
| Compliance | This is not a certified or audited product and makes no compliance claim |

## How it works

```mermaid
sequenceDiagram
  participant S as Sender browser
  participant N as Netlify CDN and functions
  participant B as Blobs store
  participant R as Recipient browser
  S->>S: make a random key, encrypt with AES-GCM
  S->>S: derive a verifier from the key, hash it
  S->>N: POST ciphertext, IV, lifetime, verifier hash
  N->>B: store the record under a new random id
  N-->>S: id
  S->>S: build the link, with the id and the key after the hash sign
  S-->>R: link, over any channel the sender picks
  R->>N: GET the reveal page. The fragment is not sent
  R->>R: person presses Reveal, browser derives the verifier from the key
  R->>N: POST id and verifier
  N->>B: check the verifier hash, then read, claim, recheck, delete
  N-->>R: ciphertext, IV
  R->>R: decrypt with the key from the link, show as text
```

## What the server can and cannot see

| Item | Does the server see it? |
|---|---|
| The secret | No. It is encrypted before it leaves the sender's browser |
| The key | No. It exists only in the link fragment |
| The ciphertext and IV | Yes, until the secret is read or expires |
| The redemption verifier | Its hash when the secret is stored, and the verifier itself when it is read. It is derived from the key with HKDF under its own label, and reveals nothing about the key |
| How long the secret is | No. Every secret is padded to the same size |
| The lifetime the sender chose | Yes |
| That a secret was created or read, and when | Yes. The application logs the event with a one-way tag, never the id |
| The client's network address | Netlify does, as any host does. The application does not log it |
| Who the sender and recipient are | No. There are no accounts |

Check SC-09 in the report drives a create and a reveal through the real pages and looks for the key and the plaintext in every request, log line and store key. Designs like this are often called zero-knowledge. That word is loose here: the host serves the code that handles the key (see Known limits).

## Security across the SDLC

Each row names the control and the file, test or pipeline step behind it. `SC-nn` is a check in [reports/security-checks.md](reports/security-checks.md), which `node demo.mjs` regenerates. The status column says how far each control has been proven. Nothing has been observed in operation, because nothing has been deployed.

| Phase | Control | Evidence | Status |
|---|---|---|---|
| Requirements | Threat model: assets, trust boundaries, data-flow diagram, STRIDE table with a mitigation or an explicit acceptance for every threat | [docs/threat-model.md](docs/threat-model.md) | Written |
| Requirements | Abuse cases for a public anonymous service, each turned into a check: storage exhaustion, file drop, link scanners, id brute force, burning a link with its id alone | [docs/threat-model.md](docs/threat-model.md), SC-03, SC-06, SC-14, SC-16, SC-22 | Tested locally |
| Design | The server never receives the key or the plaintext: the key is only ever in the link fragment | [public/js/create-page.js](public/js/create-page.js), [public/js/api.js](public/js/api.js), SC-09 | Tested locally |
| Design | Authenticated encryption, new key and IV per secret, fixed-size padding | [public/js/crypto.js](public/js/crypto.js), [test/crypto.test.js](test/crypto.test.js), SC-08 | Tested locally |
| Design | A redemption verifier derived from the key, so knowing an id is not enough to burn a secret, and a mistyped key burns nothing | [public/js/crypto.js](public/js/crypto.js), [src/server/handlers.js](src/server/handlers.js), SC-22, [test/pages.test.js](test/pages.test.js) | Tested locally |
| Design | One-time read through a claim marker, rechecked after the claim, with the remaining race written down | [src/server/store.js](src/server/store.js), SC-01, SC-02, SC-21, [docs/threat-model.md](docs/threat-model.md) | Tested locally; hosted store not tested |
| Design | Ids from the platform CSPRNG, with the expiry time inside the id | [src/server/ids.js](src/server/ids.js), SC-04, SC-14 | Tested locally |
| Design | Size and lifetime limits in one file that the browser and the server both import | [public/js/limits.js](public/js/limits.js) | Tested locally |
| Implementation | Strict server-side validation: one request shape per endpoint, exact ciphertext length, byte-counted body limit | [src/server/validate.js](src/server/validate.js), [src/server/http.js](src/server/http.js), SC-05, SC-06 | Tested locally |
| Implementation | Content-Security-Policy with no inline script and no other origin, plus HSTS, no-referrer, nosniff, frame denial and no-store | [public/_headers](public/_headers), SC-11, SC-13 | Tested locally; not as Netlify serves it |
| Implementation | The same headers on every API response, since Netlify does not apply `_headers` to functions | [src/server/http.js](src/server/http.js), SC-12 | Tested locally |
| Implementation | Same-origin, JSON-only API with no CORS | [src/server/http.js](src/server/http.js), SC-07 | Tested locally |
| Implementation | A revealed secret is written as text, and lint bans the DOM calls that parse HTML | [public/js/reveal-page.js](public/js/reveal-page.js), [eslint.config.js](eslint.config.js), SC-10, [test/lint.test.js](test/lint.test.js) | Tested locally |
| Implementation | Fixed error vocabulary. Nothing from a request or an exception is echoed | [src/server/http.js](src/server/http.js), SC-20 | Tested locally |
| Implementation | Per-IP rate limit declared on both endpoints | [netlify/functions/create.mjs](netlify/functions/create.mjs), [netlify/functions/reveal.mjs](netlify/functions/reveal.mjs), SC-17 | Config checked; Netlify enforces it, not exercised |
| Implementation | Drafts and previews of this code use a separate store from production, chosen by the deploy context Netlify passes each function. Changed code in a preview could open any store, so Deploy Previews stay off | [src/server/store.js](src/server/store.js), SC-17 | Code checked; the context comes from Netlify, not exercised |
| Verification | Unit, page and end-to-end tests, including the real function files against Netlify's local Blobs server | [test/](test/) | Run locally |
| Verification | A negative control for every gate: a committed fixture the gate must reject | [test/fixtures/](test/fixtures/) | Run locally |
| Verification | Scanner gates pass only on the tool's documented success exit with a well-formed empty report. A crash or odd exit is an error | [scripts/lib/tool-results.mjs](scripts/lib/tool-results.mjs), [test/tool-results.test.js](test/tool-results.test.js) | Run locally |
| Verification | CI: lint, tests, report drift, dependency audit, secret scan, workflow lint | [.github/workflows/ci.yml](.github/workflows/ci.yml) | Linted; not yet run on GitHub |
| Verification | CI actions pinned to commit SHAs, read-only token, scanners pinned by checksum | [.github/workflows/ci.yml](.github/workflows/ci.yml), SC-18 | Checked locally |
| Verification | A branch ruleset requiring the CI job, pull requests, and no force push or deletion on `main` | [.github/rulesets/main.json](.github/rulesets/main.json), SC-18 | File only, not applied |
| Verification | The flow driven in a real browser against the local server, including proof that the browser enforces the CSP | [scripts/browser-check.mjs](scripts/browser-check.mjs) | Run by hand with Edge |
| Release | Exact dependency versions, committed lockfile, install without lifecycle scripts, also before a scripted deploy | [package.json](package.json), [package-lock.json](package-lock.json), [scripts/deploy.mjs](scripts/deploy.mjs) | Designed and tested locally, not used for a release |
| Release | The Netlify build command is the test run, so a failing check would block a deploy | [netlify.toml](netlify.toml) | Designed, not observed: no build has run on Netlify |
| Release | Deploy scripted with preconditions, plan-only by default. An outside-in check for after the deploy, including a probe of the previous deploy | [scripts/deploy.mjs](scripts/deploy.mjs), [scripts/live-check.mjs](scripts/live-check.mjs), [docs/deploy.md](docs/deploy.md) | Written and tested against the local stand-in; never run against Netlify |
| Operations | Deny-by-default logging: no secret, ciphertext, verifier, id or address | [src/server/log.js](src/server/log.js), SC-15, [docs/operations.md](docs/operations.md) | Designed and tested locally, not observed in operation |
| Operations | Owner's kill switch, separate from an automatic hourly intake threshold that the sweep sets and lifts | [src/server/store.js](src/server/store.js), [netlify/functions/sweep.mjs](netlify/functions/sweep.mjs), SC-04, SC-16 | Designed and tested locally, not observed in operation |
| Operations | Owner purge of stored secrets by expiry range, plan-only by default | [scripts/purge.mjs](scripts/purge.mjs), [docs/operations.md](docs/operations.md) | Selection tested; never run against a store |
| Operations | Disclosure route with no personal email: `security.txt` and GitHub private vulnerability reporting | [public/.well-known/security.txt](public/.well-known/security.txt), [SECURITY.md](SECURITY.md), SC-19 | File checked; the route works only after the owner publishes |
| Operations | What to monitor and how to take the service down | [docs/operations.md](docs/operations.md) | Written, not set up |

## Facts

Every number in this README is in this table. The table is written by `node scripts/readme-facts.mjs --write` from the code, the lockfile and the last report, and `node demo.mjs` fails if it is out of date.

<!-- facts:start -->
| Fact | Value | Read from |
|---|---|---|
| Security checks passing | 22 of 22 | `reports/security-checks.json` |
| Tests passing | 135 of 135 | `reports/security-checks.json` |
| Largest secret | 4096 bytes of UTF-8 text | `public/js/limits.js` |
| Stored size of every secret | 4114 bytes, whatever its length | `public/js/limits.js` |
| Lifetimes offered | 1 hour, 1 day, 7 days | `public/js/limits.js` |
| Encryption key | 256-bit AES-GCM, 96-bit IV, new for each secret | `public/js/limits.js` |
| Random part of an id | 128 bits | `public/js/limits.js` |
| Largest request body | 8192 bytes to create, 256 bytes to reveal | `public/js/limits.js` |
| Rate limit, create | 10 requests per 60 seconds per IP | `netlify/functions/create.mjs` |
| Rate limit, reveal | 30 requests per 60 seconds per IP | `netlify/functions/reveal.mjs` |
| Expired-data sweep | @hourly | `netlify/functions/sweep.mjs` |
| Hourly intake threshold (not a hard cap) | 5000 unexpired secret records plus expired keys (secrets and claim markers) the sweep has not yet deleted, counted hourly | `src/server/store.js` |
| One client at the create limit reaches the threshold in | 8.3 hours | `src/server/store.js, netlify/functions/create.mjs` |
| Addresses at the create limit that reach it within one hour | 9 | `src/server/store.js, netlify/functions/create.mjs` |
| Longest permitted unread lifetime | 7 days | `public/js/limits.js` |
| Claim marker kept after expiry | 60 minutes | `src/server/store.js` |
| Redemption verifier | 256 bits, HKDF-SHA256 from the key; the server stores only its SHA-256 | `public/js/limits.js` |
| Runtime dependencies | 1 (@netlify/blobs 11.1.9) | `package.json` |
| Development dependencies | 4 (@eslint/js, eslint, globals, jsdom) | `package.json` |
| Packages in the lockfile | 164 | `package-lock.json` |
<!-- facts:end -->

## Threat model

The full model, with the STRIDE table and the abuse cases, is in [docs/threat-model.md](docs/threat-model.md). This is its data-flow diagram.

```mermaid
flowchart LR
  subgraph SB["Sender browser"]
    S["Create page script"]
  end
  subgraph CH["Channel chosen by the sender"]
    L["Link with id and key after the hash sign"]
  end
  subgraph RB["Recipient browser"]
    R["Reveal page script"]
  end
  subgraph NF["Netlify"]
    CDN["CDN: static files and headers"]
    RL["Per-IP rate limit"]
    FC["Function: create"]
    FR["Function: reveal"]
    FS["Function: sweep, hourly"]
    DB[("Blobs store: secrets, production only")]
    DP[("Blobs store: drafts and previews")]
    LG[("Function logs")]
  end
  S -->|"1 GET pages"| CDN
  S -->|"2 POST ciphertext, IV, lifetime, verifier hash"| RL
  RL --> FC
  FC -->|"3 create-only write of the record"| DB
  FC -->|"4 id"| S
  S -.->|"5 link, key never sent to Netlify"| L
  L -.-> R
  R -->|"6 GET pages, fragment not sent"| CDN
  R -->|"7 POST id and verifier, only after a click"| RL
  RL --> FR
  FR -->|"8 verify, read, claim, recheck, delete"| DB
  FR -->|"9 ciphertext, IV"| R
  FS -->|"delete expired, count stored"| DB
  FC -.->|"non-production deploys"| DP
  FC -->|"event and one-way id tag"| LG
  FR -->|"event and one-way id tag"| LG
```

## Known limits

Stated plainly, because a reader should not have to find them.

- **Anyone with the whole link can read the secret once.** The link is the credential for reading. If someone else opens it first, the intended recipient finds it dead, which is a signal and not a defence. Knowing only the id is no longer enough to burn a secret: the reveal needs the verifier derived from the key.
- **Whoever controls the hosting account can serve altered JavaScript.** The page that encrypts is delivered by the same host that stores the ciphertext. A changed script could send the key along. This is true of every web page that encrypts in the browser, and it is why "zero-knowledge" is loose wording for this design. The account's two-factor setting matters more than anything in this repository.
- **Nothing protects the sender's or the recipient's device.** Malware, a browser extension, a clipboard manager or someone looking at the screen sees the secret.
- **Which clock decides expiry.** The id carries its expiry time. The reveal function decides whether that time has passed with its own clock (`Date.now()` in the deployed function), once, after its last store call and just before it returns the ciphertext. The hourly sweep uses its own clock and keeps claim markers for a grace period after expiry (see the facts table), which also covers drift between the two.
- **A failed delete does not stop the read.** If deleting the ciphertext fails after a reader has won the claim, that reader still gets the secret, and the claim stops any second winner. The ciphertext stays stored until the sweep deletes it after expiry, and a `delete_failed` event is logged. This is deliberate: refusing the winner would lose the secret without making it any safer.
- **A previewer that redeems the link consumes it.** Loading the reveal page requests nothing, so passive fetches by link scanners and chat previews are safe. A tool that has the full link and performs the redemption, by pressing Reveal or by deriving the verifier and sending the POST itself, uses the secret up like any recipient.
- **A secret can be lost unread.** If the response is lost after the server has claimed the secret, it is gone. The design prefers losing a secret to showing it twice.
- **The one-time guarantee under simultaneous readers depends on the hosted store.** It rests on a create-only write that Netlify documents as atomic. The local emulator's is not, and the hosted one has not been tested. See "The one-time read" in the threat model.
- **A ciphertext is not bound to its id or lifetime.** The encryption's additional data names only the format. Anyone holding a ciphertext, the server included, could store it again under a new id and lifetime, and it would still decrypt with the original key. It would still need the original verifier hash to be read.
- **The intake threshold is an hourly check, not a cap.** The sweep counts unexpired secret records, plus the expired keys it could not delete in that run, once an hour, and closes intake when the count is at or over the threshold. Between sweeps, storage can overshoot it. Expired secrets stay stored until a sweep deletes them. A single patient client, staying under the per-IP rate limit, can fill it on its own. The facts table gives how long that takes and the longest permitted unread lifetime. Expiry alone does not lift the brake. A sweep whose count is below the threshold deletes the brake. The count falls as sweeps delete expired junk, which can take several sweeps when the backlog is larger than one sweep deletes; a purge deletes selected secret records and can lower it sooner, while claim markers and keys whose delete failed still count. A sweep that fails before it reaches the brake, or whose delete of the brake fails, leaves the brake as it was; one that fails only in its last step, reading the intake status, has already changed it. Intake reopens when the brake is clear, unless the owner's switch is set. Purging is described in docs/operations.md.
- **The rate limit is per IP and per domain.** Many addresses, each under the limit, fill the threshold faster. Every deploy is also reachable at its own permalink domain, which gets its own budget. Old deploys should be deleted (see [docs/operations.md](docs/operations.md)).
- **An earlier production deploy keeps running its own code.** Netlify keeps every deploy reachable at a permalink, and an earlier production deploy still uses the production store. After a security fix, the earlier deploy stays exploitable until it is deleted.
- **The non-production store is not swept.** The scheduled sweep runs only on the published deploy and opens only the production store. Expired data from draft deploys is refused but stays stored until deleted by hand (docs/deploy.md).
- **The free hosting tier has a usage ceiling.** A flood can make the site unavailable. It cannot expose a secret.
- **No accounts, no audit trail, no recovery.** An operator cannot tell who created or read a secret and cannot restore one.
- **No independent human review.** No third party has audited this, and the owner has not yet reviewed the code.

## Not verified

Nothing here has been deployed, so these have not been observed. `node scripts/live-check.mjs <url>` exists to check most of them once a site is live.

| Not verified | Why not | What will show it |
|---|---|---|
| Any behaviour on Netlify at all | No site exists | The first deploy |
| The CI workflow | Nothing has been pushed, so it is not yet run on GitHub. It was linted locally | The first push |
| The branch ruleset | It is a committed file. No repository exists to apply it to | Applying it (Owner steps) and opening a pull request with a failing check |
| Headers as Netlify serves them | They were read from `public/_headers` with this project's own reader, not Netlify's | `live-check`: "static headers as served" |
| TLS, the HTTPS redirect and HSTS in practice | The local server speaks plain HTTP | `live-check`: "http redirects to https" |
| Rate limiting, and whether permalink domains get separate budgets | Netlify enforces it. Only the declared config is checked | `live-check --probe-rate-limit`, run against the main URL and a permalink |
| Exactly one winner among simultaneous readers on the hosted store | Asserted on the in-memory store only | `live-check`: "simultaneous readers" |
| Strong-consistency reads inside a deployed function | The local Blobs server has one copy of the data | `live-check`: "create" and "second read fails" |
| That drafts and previews really get a non-production deploy context | The context is supplied by Netlify. Locally there is none, so the stand-in uses the non-production store | A draft deploy, then `netlify blobs:list secrets` showing nothing from it |
| That deleting an earlier deploy stops its functions | Needs real deploys. `live-check --previous` can show an old deploy is still live, but never that it is gone, because the platform's answer for a deleted deploy has not been seen | Opening the permalink by hand after deleting it |
| Routing of the functions, and what a GET to an API path returns | Netlify's router is emulated locally by a small script | `live-check`: "GET does not consume" |
| The hourly sweep running on schedule | Scheduled functions run only on a published deploy | The function log |
| The kill-switch and purge commands writing to the store the functions read | They use the Netlify CLI against a real project | Step 6 in [docs/deploy.md](docs/deploy.md) |
| The Netlify build running `node demo.mjs` successfully | No build has run there | The first deploy log |
| Browsers other than Chromium | `browser-check` was run with Edge only | A manual pass in Firefox and Safari |
| Mermaid diagrams as GitHub renders them | No renderer was available locally | Opening this README on GitHub |

What was verified locally, and against what:

| Verified | Against |
|---|---|
| The security checks and the test suite | The real handlers, page code and config files, in-process, with an in-memory store |
| Create, reveal once, second read refused, through the real files in `netlify/functions` | The real `@netlify/blobs` client and the `BlobsServer` that ships with it, which is Netlify's local store and not the hosted one |
| The pages in a real browser, including CSP enforcement and the verifier | Edge, headless, against the local stand-in server. Run by hand with `node scripts/browser-check.mjs`, not part of `node demo.mjs` or CI |
| The secret scan, dependency audit and workflow lint, each with its negative control and with a failing tool shown to fail the gate | gitleaks, `npm audit` and actionlint, run locally, and stubbed tool results in [test/tool-results.test.js](test/tool-results.test.js). Results are in [DIRECTION.md](DIRECTION.md), section 5 |

## Run and test locally

Needs Node from `.nvmrc` or newer. Nothing is installed globally.

```sh
npm ci
node demo.mjs
```

`node demo.mjs` runs the test suite and the security checks, rewrites `reports/security-checks.md` and `.json`, and checks the facts table above. It starts nothing that keeps running. `node demo.mjs --json` prints the same result as JSON.

| Command | What it does |
|---|---|
| `npm test` | The test suite alone |
| `npm run lint` | ESLint, including the bans on HTML-parsing DOM calls and on `Math.random` |
| `npm run audit:deps` | `npm audit`, and a fixture lockfile it must flag |
| `npm run scan:secrets` | gitleaks over the tree and the history, and a fixture it must flag. Needs gitleaks on PATH or `GITLEAKS_BIN` |
| `npm run lint:workflows` | actionlint, and a fixture it must reject. Needs actionlint on PATH or `ACTIONLINT_BIN` |
| `npm run probe:race` | Measures simultaneous readers against the in-memory store and the local Blobs server |
| `npm run browser-check` | Drives the pages in headless Chrome or Edge. Needs one installed, or `BROWSER_BIN` |
| `npm run dev` | Serves the app on a local port until stopped. A stand-in for Netlify, not Netlify |

Each script prints text by default and JSON with `--json`, and exits non-zero on failure.

## Deploying

The owner deploys. The script plans by default and deploys only when told to:

```sh
node scripts/deploy.mjs
node scripts/deploy.mjs --prod --confirm
node scripts/live-check.mjs <the URL the deploy prints> --probe-rate-limit --previous <permalink of the deploy before>
```

One-time setup, the draft-deploy path, the follow-up steps and rollback are in [docs/deploy.md](docs/deploy.md).

## Owner steps

1. Review the code and add any corrections to [DIRECTION.md](DIRECTION.md), section 3.
2. Decide the public repository name. `SECURITY.md` and `security.txt` assume `Zacharon/secure-app`. If the name differs, change both. A test keeps them in agreement.
3. Publish the repository, then switch on private vulnerability reporting in its settings so the disclosure link works.
4. Apply the branch ruleset, which is not applied yet: `gh api --method POST repos/Zacharon/secure-app/rulesets --input .github/rulesets/main.json`. Without it, a failing CI run blocks nothing.
5. Switch on two-factor authentication for the Netlify account, then deploy as in [docs/deploy.md](docs/deploy.md). If the site is ever linked to GitHub, keep Deploy Previews off.
6. Run the live check. Then change the `deployment-status` marker at the top of this file to `deployed` with the URL, put the URL and what the check showed in the Live URL row, and add the `Canonical:` line to `security.txt`. The tests accept that edit and refuse a half-done one.

## What I would do next

- Run the live check and settle the simultaneous-reader question on the hosted store. If more than one reader can win, move the claim to a store with real transactions.
- Add an optional passphrase, so the link alone is not enough.
- Publish hashes of the served scripts and a way to compare them, to make silent changes to the JavaScript harder to hide.
- Add a global rate limit in front of the create endpoint, which the free plan does not offer, and count stored secrets on create instead of hourly.
- Bind the ciphertext to its lifetime in the additional data, which needs the server to issue the id before the browser encrypts.
- Run `browser-check` in CI, once it has been proven on a GitHub runner.
- Alerting on the signals listed in [docs/operations.md](docs/operations.md).

## Repository map

| Path | What is there |
|---|---|
| `public/` | The static site: two pages, their scripts and styles, `_headers`, `security.txt` |
| `netlify/functions/` | Three thin function files: create, reveal, sweep |
| `src/server/` | The API logic: validation, ids, storage, HTTP helpers, logging |
| `scripts/` | The security checks, the policy functions, the local server and the command-line tools |
| `test/` | Tests, and `fixtures/` holding the negative controls |
| `docs/` | [Architecture](docs/architecture.md), threat model, operations, deploy |
| `reports/` | The committed output of `node demo.mjs` |
| `.github/` | The CI workflow and the branch ruleset |
| `demo.mjs` | The one command |

## License

MIT. See [LICENSE](LICENSE).
