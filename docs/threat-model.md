# Threat model

Method: STRIDE over a data-flow diagram. Scope: the Burn Note application in this repository and the way it is meant to be hosted on Netlify. Written before the first deploy, so it describes the intended deployment, not an observed one. Revised after an independent review from another AI vendor and a separate threat-model pass, both logged in [DIRECTION.md](../DIRECTION.md), section 4.

Every mitigation below names the file that implements it and, where one exists, the check in [reports/security-checks.md](../reports/security-checks.md) that tries to disprove it. A threat with no mitigation is marked **Accepted** with the reason.

## What is being protected

| Id | Asset | Why it matters |
|---|---|---|
| A1 | The plaintext secret | The reason the service exists |
| A2 | The AES key in the link fragment | Whoever has it and the ciphertext has the secret |
| A3 | The ciphertext at rest | Useless without A2, but still not for anyone to collect |
| A4 | The one-time property | A second reader should be impossible, and a first reader should be noticed |
| A5 | Storage and request quota | A free anonymous service is a target for filling up |
| A6 | The JavaScript the site serves | It is the code that sees A1 and A2. If it is altered, everything else is void |
| A7 | The hosting account and the repository | They control A6 |

## Trust boundaries

| Id | Boundary | What crosses it |
|---|---|---|
| TB1 | Browser to Netlify | Pages and scripts one way. Ciphertext, IV, lifetime and id the other. Never the key, never the plaintext |
| TB2 | Netlify CDN and rate limiter to the functions | Requests that passed the platform's per-IP limit |
| TB3 | Functions to the Blobs store | Ciphertext records with a verifier hash, claim markers, the owner's switch and the automatic brake |
| TB6 | One deploy to another | Every deploy is reachable at its own permalink. Production deploys share the production store; drafts and previews get a separate one |
| TB4 | Sender to recipient | The link, over a channel this project does not control |
| TB5 | Repository to Netlify | Source code becoming the served site |

## Data flow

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

Steps 2 and 7 cross TB1 and TB2. Steps 3 and 8 cross TB3. Step 5 crosses TB4 and is outside the system.

## STRIDE

Status values: **Mitigated** (a control exists and a check tries to break it), **Partly** (a control exists and a stated gap remains), **Accepted** (no control, with the reason).

| Id | STRIDE | Threat | Mitigation | Where | Status |
|---|---|---|---|---|---|
| T01 | Spoofing | Someone guesses or forges an id to fetch another person's ciphertext | Ids carry random bits from the platform CSPRNG. Malformed ids are refused before the store is touched. Unknown, expired and already-read ids get the same answer. The ciphertext is useless without the key anyway | `src/server/ids.js`, `src/server/validate.js`, SC-14 | Mitigated |
| T02 | Spoofing | A look-alike site collects secrets | HTTPS only with HSTS on the real site. Nothing stops a different domain | `public/_headers` | Accepted: a look-alike domain is outside this system |
| T03 | Tampering | Ciphertext or IV is changed in storage or in transit | AES-GCM authenticates both. A changed byte makes decryption fail, and the page says so | `public/js/crypto.js`, SC-08 | Mitigated |
| T04 | Tampering | A secret that contains HTML or script runs in the recipient's browser | The secret is written with `textContent`. The CSP allows no inline script. Lint bans the HTML-parsing DOM APIs | `public/js/reveal-page.js`, `public/_headers`, `eslint.config.js`, SC-10, SC-11, `test/lint.test.js` | Mitigated |
| T05 | Tampering | A request carries extra or malformed fields to reach unexpected code paths | Each endpoint accepts exactly one shape and refuses the rest | `src/server/validate.js`, SC-06 | Mitigated |
| T06 | Tampering | The served JavaScript is altered: by whoever controls the hosting account, by a compromised dependency, or by a compromised CI action | No third-party script origin. One runtime dependency, pinned exactly, with a committed lockfile and an audit in CI. Actions pinned by commit SHA. The site is deployed by the owner, not by CI, so CI holds no deploy credential | `public/_headers`, `package.json`, `package-lock.json`, `.github/workflows/ci.yml`, SC-13, SC-18 | Partly. The hosting account holder can always serve different code. That is inherent in encryption delivered by a web page, and the README says so |
| T07 | Repudiation | Nobody can show who created or read a secret | None, by design. The service is anonymous and logs no address | `src/server/log.js` | Accepted: identifying people would cost more privacy than it buys. A recipient does learn that someone else read first, because the link is dead |
| T08 | Information disclosure | The operator, the platform or someone who breaches the store reads secrets | The server receives the ciphertext, the IV, the lifetime and the verifier's hash, and at reveal the verifier. It never receives the key or the plaintext: the key stays in the link fragment, which browsers do not send | `public/js/create-page.js`, `public/js/api.js`, SC-09 | Mitigated, subject to T06 |
| T09 | Information disclosure | The key leaks through a Referer header, a log, a cache or the address bar | `Referrer-Policy: no-referrer`. No request leaves the site. Responses are `no-store`. The fragment is removed from the address bar and history entry once the link is used | `public/_headers`, `public/js/reveal-page.js`, SC-11, `test/pages.test.js` | Partly. Before it is used, the link sits wherever the sender put it: chat history, clipboard, browser sync |
| T10 | Information disclosure | The length of the ciphertext reveals the length of the secret | Every secret is padded to one size before encryption | `public/js/crypto.js`, SC-09 | Mitigated |
| T11 | Information disclosure | Logs contain a ciphertext, an id or a client address | The logger writes only fields on a fixed list. Ids appear as a one-way tag | `src/server/log.js`, SC-15 | Mitigated for the application's own logs. What Netlify records about each request is outside this repository |
| T12 | Information disclosure | An error message reveals internals or echoes input | A fixed set of error codes. Exceptions are logged by class name only | `src/server/http.js`, `src/server/handlers.js`, SC-20 | Mitigated |
| T13 | Information disclosure | The link is intercepted on its way to the recipient | None possible from here. The one-time property turns silent interception into a noticed one | `src/server/store.js`, SC-01 | Accepted: anyone with the whole link can read the secret once |
| T14 | Information disclosure | The same secret is read twice, by replay, by two requests at the same moment, or by a request that stalls across another read, the expiry and a sweep | A claim marker written with a create-only write, read back, then the expiry and the ciphertext's presence checked again, then the ciphertext deleted. Claim markers are kept for a grace period after expiry | `src/server/store.js`, SC-01, SC-02, SC-21 | Partly. See "The one-time read" below |
| T15 | Denial of service | Storage is filled with junk secrets | Fixed record size, a longest lifetime, a per-IP rate limit, an hourly sweep, an hourly intake threshold, an owner kill switch the sweep cannot undo, and an owner purge by expiry range | `src/server/validate.js`, `netlify/functions/*.mjs`, `src/server/store.js`, `scripts/purge.mjs`, SC-06, SC-16, SC-17 | Partly. The threshold is checked hourly and overshoots between checks. One client under the limit fills it in hours, a handful of addresses within one hour (README facts table). Junk with the longest lifetime keeps the brake set until a sweep counts fewer than the threshold, once enough of the junk has expired and been deleted or been purged, and deletes the brake successfully; the owner's switch still governs intake. A sweep that fails before it reaches the brake leaves it as it was |
| T16 | Denial of service | The service is used as a file drop or to host malware | One fixed-size ciphertext per request, text only, readable once, never served as a page or a download | `src/server/validate.js`, SC-05, SC-06 | Mitigated |
| T17 | Denial of service | A link scanner or a chat preview opens the link and uses it up | Loading the page requests nothing. Reading needs a click that sends a POST. GET on the endpoint is refused | `public/js/reveal-page.js`, `src/server/http.js`, SC-03 | Mitigated for scanners that fetch or render. Not for a tool that has the whole link and clicks buttons |
| T17b | Denial of service | Someone who learns only an id (from a log, a screenshot that cropped the key, a partial copy) burns the secret | The reveal needs a verifier derived from the key with HKDF. The server stores only its SHA-256 and compares in constant time before claiming. An id alone gets 400, a wrong verifier 404, and nothing is claimed | `public/js/crypto.js`, `src/server/handlers.js`, `src/server/validate.js`, SC-22 | Mitigated. Before the cross-vendor review this was open: an id-only request returned 200 and the real recipient then got 404 |
| T18 | Denial of service | A truncated or mistyped link burns the secret | The page checks the fragment's shape before making any request, which catches truncation. A key with a wrong character still has the right shape, so the page sends a wrong verifier, and the server refuses without claiming | `public/js/crypto.js`, `src/server/handlers.js`, `test/pages.test.js` ("a mistyped key is refused by the server and does not burn the secret") | Mitigated. Until the verifier was added, a one-character typo passed the shape check and burned the secret, so the earlier "Mitigated" covered truncation only |
| T19 | Denial of service | A flood of requests uses up the free hosting quota | Per-IP rate limit on both endpoints. Cheap refusal paths that do not touch the store | `netlify/functions/*.mjs`, SC-04, SC-14, SC-17 | Accepted beyond that: the free tier has a hard usage ceiling, and the site stops when it is reached. Secrets are not exposed by that, only unavailable. The limit aggregates by IP and domain, and every deploy permalink is its own domain, so old deploys multiply a client's budget until they are deleted |
| T20 | Denial of service | Ids are brute-forced | The random part is too large to search, and each guess costs the attacker a rate-limited request | `src/server/ids.js`, SC-14 | Mitigated |
| T21 | Elevation of privilege | Another website makes visitors' browsers call the API | Requests the browser marks as not same-origin are refused. Only `application/json` is accepted, and no CORS header is ever sent | `src/server/http.js`, SC-07 | Mitigated |
| T22 | Elevation of privilege | The page is framed and the visitor is tricked into clicking Reveal | `frame-ancestors 'none'` and `X-Frame-Options: DENY` | `public/_headers`, SC-11 | Mitigated |
| T23 | Elevation of privilege | A compromised CI job pushes code or leaks credentials | The workflow token is read-only, the workflow uses no secrets, and it does not deploy | `.github/workflows/ci.yml`, SC-18 | Mitigated |
| T24 | Tampering | A change that fails CI is merged anyway | A branch ruleset requiring the CI job, pull requests, and no force push or deletion | `.github/rulesets/main.json`, SC-18 | Partly. The ruleset is a committed file and has not been applied, so today it blocks nothing |
| T25 | Elevation of privilege | An earlier production deploy, still reachable at its permalink, runs code a fix has replaced, against the production store | Delete deploys a fix replaces; `live-check --previous` reports whether an old deploy's API still answers | `docs/operations.md`, `scripts/live-check.mjs` | Partly. A procedure, not a control. Not verified until deployed |
| T26 | Elevation of privilege | A draft, branch deploy or Deploy Preview runs unreviewed code against real secrets | Each function picks its store from the deploy context; only "production" gets the production store. That covers this repository's code only: changed code in a preview can open any store on the site. So Deploy Previews stay off if the site is linked to GitHub, and that is the control for unreviewed code | `src/server/store.js`, `netlify/functions/*.mjs`, SC-17, `docs/deploy.md` | Partly. The context comes from Netlify and has not been observed |
| T27 | Tampering | A stored ciphertext is posted again under a new id or lifetime | None. The AES-GCM additional data binds only the format string, because the id is issued after encryption. A re-posted copy still needs the original verifier hash to be read, and reveals nothing new | `public/js/crypto.js` | Accepted, and stated in the README's known limits |

## Abuse cases for a public anonymous service

| Abuse | What the abuser does | What stops or limits it | Threats |
|---|---|---|---|
| Storage exhaustion | Creates secrets in a loop | Fixed size, longest lifetime, per-IP limit, sweep, cap, kill switch | T15, T19 |
| File drop | Tries to store a file and share the link as a download | The only thing stored is one fixed-size ciphertext, returned once as JSON | T16 |
| Scanner burns the link | A mail gateway or chat app fetches the link before the recipient | Nothing is consumed without a click and a POST | T17 |
| Id brute force | Requests ids hoping to hit a live one | Id size, rate limit, uniform 404, and the ciphertext is no use without the key | T01, T20 |
| Phishing lure | Sends a Burn Note link that says "log in here" | A secret is shown as plain text and cannot be a clickable or active page | T04 |
| Burning someone's secret | Opens a link meant for another person | Not preventable with the whole link. It is at least noticeable | T13 |
| Burning with an id alone | Sends a reveal for an id seen somewhere without its key | The verifier: nothing is claimed without it | T17b |
| Old deploy as a side door | Uses an earlier deploy's permalink, after a fix, or for a fresh rate-limit budget | Delete old deploys; `live-check --previous` | T19, T25 |

## The one-time read

This is the hard part of the design, so it gets its own section.

### What the platform documents

Checked against Netlify's Blobs documentation on 2026-11-16:

- Reads are eventually consistent by default. Updates and deletions reach every edge location within 60 seconds. A store or a single read can opt in to strong consistency.
- `set` accepts `onlyIfNew` (write only if the key does not exist) and `onlyIfMatch` (write only if the entry's ETag matches). The page calls these "atomic, conditional writes".
- The same documentation still says, under troubleshooting, that "the last write wins" and that Blobs "does not include a concurrency control mechanism".
- `delete` takes a key and nothing else. There is no conditional delete and no transaction across keys.

So there is no single call that returns a value and deletes it atomically. The strongest primitive on offer is the create-only write.

### The design

`consume` in [src/server/store.js](../src/server/store.js):

1. Read `s/<id>` with strong consistency. If it is absent, or the SHA-256 of the presented verifier does not equal the stored hash (constant-time compare), answer "not found" and write nothing.
2. Write `c/<id>` with `onlyIfNew`, holding a random nonce. If the write reports that it changed nothing, another request claimed first: answer "not found".
3. Read `c/<id>` back. If it does not hold this request's nonce, answer "not found".
4. Read `s/<id>` again. If it is gone, answer "not found".
5. Delete `s/<id>`.
6. Decide expiry, once, with the reveal function's clock, after every store call and with nothing awaited before the return. If the id has expired, answer "not found" and release nothing.
7. Return the ciphertext read in step 4.

The claim marker stays for a grace period after the id's own expiry (the README facts table gives it), then the sweep removes it. The grace period is far longer than a function may run.

Step 1 comes first so that a request for an id that never existed, or with the wrong verifier, writes nothing. Otherwise the reveal endpoint would itself be a way to fill storage, or to burn a secret with its id alone.

Why steps 4 and 6 exist. The cross-vendor review found this interleaving, and it was reproduced deterministically against the real handlers before the fix: reader A passes the expiry check and reads the ciphertext a moment before expiry, then stalls. Reader B claims, deletes and gets the secret. The id expires and a sweep removes B's claim marker. A resumes, its create-only claim now succeeds, and it returned the ciphertext it had read: two 200s, both decrypting. A marker can only be created a second time after the sweep has removed the first, which is after expiry plus the grace period. So the expiry decision in step 6 refuses that reader, however early it read. SC-21 and `test/handlers.test.js` run this interleaving, and a fixture without the post-claim checks gives two 200s.

Why step 6 comes last. In round 2 the expiry check sat before the second read. The cross-vendor re-review pointed out that a reader stalled inside that read until after the expiry still returned the secret. Reproduced before the fix: a decryptable 200 five seconds after expiry, to the one reader holding the claim. It was a release after expiry, not a second read. Moving the decision after the last store call closes it: "regression: a reveal stalled in the post-claim read past expiry gets 404" in `test/handlers.test.js`, with a fixture of the round-2 order as negative control.

### What each failure does

| Failure | Result |
|---|---|
| The function stops after step 2 or 3 | The claim exists, the ciphertext was never returned. The secret is lost unread. The leftover ciphertext is unreadable and is swept at expiry |
| The delete in step 5 fails | The winner still gets the secret. A `delete_failed` event is logged. The leftover ciphertext cannot be claimed again |
| The response is lost on the way to the browser | The secret is lost unread |
| The Blobs client retries the claim after a server error that had in fact succeeded | The retry is told the key exists. The request believes it lost. The secret is lost unread |

Every one of these fails closed: a secret can be lost, but not read twice. The service is at-most-once, not exactly-once.

### What was verified, and against what

| Property | In-memory store | Real `@netlify/blobs` client with its local `BlobsServer` | Netlify's hosted store |
|---|---|---|---|
| A second read, after the first has finished, fails | Verified: `test/handlers.test.js`, `test/store.test.js`, SC-01 | Verified: `test/store.test.js`, `test/local-server.test.js` | Not verified |
| `onlyIfNew` reports `modified: false` for an existing key | Verified | Verified: `test/store.test.js` | Not verified |
| Of several simultaneous readers exactly one wins | Verified: SC-02, `test/handlers.test.js` | Not asserted. See below | Not verified |
| A reader stalled across another read, the expiry and a sweep gets nothing | Verified: SC-21, `test/handlers.test.js` | Partly: the expiry check after a won claim runs against the real client in `test/store.test.js` | Not verified |
| A wrong verifier claims nothing | Verified: SC-22 | Verified: `test/store.test.js` | Not verified |

The in-memory store makes the create-only write atomic, because it checks and writes without yielding. The local `BlobsServer` does not: it checks whether the file exists and writes it in separate asynchronous steps. `node scripts/race-probe.mjs` measures the effect. On that server, a claim alone lets several simultaneous readers win, and the claim with the read-back in step 3 lets far fewer win. The numbers depend on timing, so they are printed by the probe and not committed. The run made while building this is recorded in [DIRECTION.md](../DIRECTION.md), section 4.

That probe is why step 3 exists. It is a second gate for the case where the hosted store's create-only write turns out to be weaker than documented.

### The race that remains

If the hosted store's `onlyIfNew` is atomic, as documented, there is no race: one request creates the marker within its lifetime, and any request that creates it again does so after expiry and is refused by step 6. This relies on the function clock and the sweep clock agreeing to within the grace period.

If it is not, two requests can both win in this order: request B passes the store's existence check, request A writes its nonce and reads it back, and only then does B's write land and B read its own nonce back. Step 3 narrows the window to that interleaving. It does not close it.

Nothing in this repository can settle which case holds. `node scripts/live-check.mjs <url>` fires simultaneous readers at a deployed site and reports how many won. Until that has been run, the claim this project makes is the conditional one above.

## Not covered

- The recipient's and sender's devices: malware, shoulder surfing, clipboard managers, browser extensions.
- The channel the link is sent over.
- A hosting provider or account holder acting against the service's users (T06).
- Legal process against the hosting provider. It would yield ciphertext without keys.
- Availability under a determined flood (T19).
