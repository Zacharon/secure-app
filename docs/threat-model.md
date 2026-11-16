# Threat model

Method: STRIDE over a data-flow diagram. Scope: the Burn Note application in this repository and the way it is meant to be hosted on Netlify. Written before the first deploy, so it describes the intended deployment, not an observed one.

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
| TB3 | Functions to the Blobs store | Ciphertext records, claim markers, one intake flag |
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
    DB[("Blobs store: secrets")]
    LG[("Function logs")]
  end
  S -->|"1 GET pages"| CDN
  S -->|"2 POST ciphertext, IV, lifetime"| RL
  RL --> FC
  FC -->|"3 create-only write of the record"| DB
  FC -->|"4 id"| S
  S -.->|"5 link, key never sent to Netlify"| L
  L -.-> R
  R -->|"6 GET pages, fragment not sent"| CDN
  R -->|"7 POST id, only after a click"| RL
  RL --> FR
  FR -->|"8 read, claim, delete"| DB
  FR -->|"9 ciphertext, IV"| R
  FS -->|"delete expired, count stored"| DB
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
| T08 | Information disclosure | The operator, the platform or someone who breaches the store reads secrets | The server only ever receives ciphertext. The key stays in the link fragment, which browsers do not send | `public/js/create-page.js`, `public/js/api.js`, SC-09 | Mitigated, subject to T06 |
| T09 | Information disclosure | The key leaks through a Referer header, a log, a cache or the address bar | `Referrer-Policy: no-referrer`. No request leaves the site. Responses are `no-store`. The fragment is removed from the address bar and history entry once the link is used | `public/_headers`, `public/js/reveal-page.js`, SC-11, `test/pages.test.js` | Partly. Before it is used, the link sits wherever the sender put it: chat history, clipboard, browser sync |
| T10 | Information disclosure | The length of the ciphertext reveals the length of the secret | Every secret is padded to one size before encryption | `public/js/crypto.js`, SC-09 | Mitigated |
| T11 | Information disclosure | Logs contain a ciphertext, an id or a client address | The logger writes only fields on a fixed list. Ids appear as a one-way tag | `src/server/log.js`, SC-15 | Mitigated for the application's own logs. What Netlify records about each request is outside this repository |
| T12 | Information disclosure | An error message reveals internals or echoes input | A fixed set of error codes. Exceptions are logged by class name only | `src/server/http.js`, `src/server/handlers.js`, SC-20 | Mitigated |
| T13 | Information disclosure | The link is intercepted on its way to the recipient | None possible from here. The one-time property turns silent interception into a noticed one | `src/server/store.js`, SC-01 | Accepted: anyone with the link can read the secret once |
| T14 | Information disclosure | The same secret is read twice, by replay or by two requests at the same moment | A claim marker written with a create-only write, then read back, then the ciphertext is deleted | `src/server/store.js`, SC-01, SC-02 | Partly. See "The one-time read" below |
| T15 | Denial of service | Storage is filled with junk secrets | Fixed record size, a longest lifetime, a per-IP rate limit, an hourly sweep, a cap that closes intake, and an owner kill switch | `src/server/validate.js`, `netlify/functions/*.mjs`, `src/server/store.js`, SC-06, SC-16, SC-17 | Partly. Many addresses each under the limit can still fill the cap, and the cap is only checked hourly |
| T16 | Denial of service | The service is used as a file drop or to host malware | One fixed-size ciphertext per request, text only, readable once, never served as a page or a download | `src/server/validate.js`, SC-05, SC-06 | Mitigated |
| T17 | Denial of service | A link scanner or a chat preview opens the link and uses it up | Loading the page requests nothing. Reading needs a click that sends a POST. GET on the endpoint is refused | `public/js/reveal-page.js`, `src/server/http.js`, SC-03 | Mitigated for scanners that fetch or render. Not for a tool that clicks buttons |
| T18 | Denial of service | A truncated or mistyped link burns the secret | The page checks the whole fragment before making any request | `public/js/crypto.js`, `test/pages.test.js` | Mitigated |
| T19 | Denial of service | A flood of requests uses up the free hosting quota | Per-IP rate limit on both endpoints. Cheap refusal paths that do not touch the store | `netlify/functions/*.mjs`, SC-04, SC-14, SC-17 | Accepted beyond that: the free tier has a hard usage ceiling, and the site stops when it is reached. Secrets are not exposed by that, only unavailable |
| T20 | Denial of service | Ids are brute-forced | The random part is too large to search, and each guess costs the attacker a rate-limited request | `src/server/ids.js`, SC-14 | Mitigated |
| T21 | Elevation of privilege | Another website makes visitors' browsers call the API | Requests the browser marks as not same-origin are refused. Only `application/json` is accepted, and no CORS header is ever sent | `src/server/http.js`, SC-07 | Mitigated |
| T22 | Elevation of privilege | The page is framed and the visitor is tricked into clicking Reveal | `frame-ancestors 'none'` and `X-Frame-Options: DENY` | `public/_headers`, SC-11 | Mitigated |
| T23 | Elevation of privilege | A compromised CI job pushes code or leaks credentials | The workflow token is read-only, the workflow uses no secrets, and it does not deploy | `.github/workflows/ci.yml`, SC-18 | Mitigated |

## Abuse cases for a public anonymous service

| Abuse | What the abuser does | What stops or limits it | Threats |
|---|---|---|---|
| Storage exhaustion | Creates secrets in a loop | Fixed size, longest lifetime, per-IP limit, sweep, cap, kill switch | T15, T19 |
| File drop | Tries to store a file and share the link as a download | The only thing stored is one fixed-size ciphertext, returned once as JSON | T16 |
| Scanner burns the link | A mail gateway or chat app fetches the link before the recipient | Nothing is consumed without a click and a POST | T17 |
| Id brute force | Requests ids hoping to hit a live one | Id size, rate limit, uniform 404, and the ciphertext is no use without the key | T01, T20 |
| Phishing lure | Sends a Burn Note link that says "log in here" | A secret is shown as plain text and cannot be a clickable or active page | T04 |
| Burning someone's secret | Opens a link meant for another person | Not preventable. It is at least noticeable | T13 |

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

1. Read `s/<id>` with strong consistency. If it is absent, answer "not found".
2. Write `c/<id>` with `onlyIfNew`, holding a random nonce. If the write reports that it changed nothing, another request claimed first: answer "not found".
3. Read `c/<id>` back. If it does not hold this request's nonce, answer "not found".
4. Delete `s/<id>`.
5. Return the ciphertext read in step 1.

The claim marker stays until the id's own expiry time has passed, when the sweep removes it. A request that read the ciphertext just before it was deleted therefore still finds the claim taken.

Step 1 comes first so that a request for an id that never existed writes nothing. Otherwise the reveal endpoint would itself be a way to fill storage.

### What each failure does

| Failure | Result |
|---|---|
| The function stops after step 2 or 3 | The claim exists, the ciphertext was never returned. The secret is lost unread. The leftover ciphertext is unreadable and is swept at expiry |
| The delete in step 4 fails | The winner still gets the secret. A `delete_failed` event is logged. The leftover ciphertext cannot be claimed again |
| The response is lost on the way to the browser | The secret is lost unread |
| The Blobs client retries the claim after a server error that had in fact succeeded | The retry is told the key exists. The request believes it lost. The secret is lost unread |

Every one of these fails closed: a secret can be lost, but not read twice. The service is at-most-once, not exactly-once.

### What was verified, and against what

| Property | In-memory store | Real `@netlify/blobs` client with its local `BlobsServer` | Netlify's hosted store |
|---|---|---|---|
| A second read, after the first has finished, fails | Verified: `test/handlers.test.js`, `test/store.test.js`, SC-01 | Verified: `test/store.test.js`, `test/local-server.test.js` | Not verified |
| `onlyIfNew` reports `modified: false` for an existing key | Verified | Verified: `test/store.test.js` | Not verified |
| Of several simultaneous readers exactly one wins | Verified: SC-02, `test/handlers.test.js` | Not asserted. See below | Not verified |

The in-memory store makes the create-only write atomic, because it checks and writes without yielding. The local `BlobsServer` does not: it checks whether the file exists and writes it in separate asynchronous steps. `node scripts/race-probe.mjs` measures the effect. On that server, a claim alone lets several simultaneous readers win, and the claim with the read-back in step 3 lets far fewer win. The numbers depend on timing, so they are printed by the probe and not committed. The run made while building this is recorded in [DIRECTION.md](../DIRECTION.md), section 4.

That probe is why step 3 exists. It is a second gate for the case where the hosted store's create-only write turns out to be weaker than documented.

### The race that remains

If the hosted store's `onlyIfNew` is atomic, as documented, there is no race: one request creates the marker and every other request is refused.

If it is not, two requests can both win in this order: request B passes the store's existence check, request A writes its nonce and reads it back, and only then does B's write land and B read its own nonce back. Step 3 narrows the window to that interleaving. It does not close it.

Nothing in this repository can settle which case holds. `node scripts/live-check.mjs <url>` fires simultaneous readers at a deployed site and reports how many won. Until that has been run, the claim this project makes is the conditional one above.

## Not covered

- The recipient's and sender's devices: malware, shoulder surfing, clipboard managers, browser extensions.
- The channel the link is sent over.
- A hosting provider or account holder acting against the service's users (T06).
- Legal process against the hosting provider. It would yield ciphertext without keys.
- Availability under a determined flood (T19).
