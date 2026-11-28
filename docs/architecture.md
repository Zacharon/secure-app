# Burn Note architecture

Burn Note creates a share link for one encrypted text note. The product has no accounts, recovery, or public read-by-ID operation. A sender chooses from the supported lifetimes. A recipient explicitly opens the link once. The browser holds the plaintext and encryption key, and the server gets the encrypted record and the data needed to authorize redemption. [DIRECTION.md](../DIRECTION.md) records the product decisions. The [threat model](threat-model.md) and [operations guide](operations.md) own the security and operational limits.

## Runtime dependencies

```mermaid
flowchart LR
  Pages["Create and reveal HTML"] --> Entries["Browser entry modules"]
  Entries --> UI["Page controllers"]
  UI --> API["Browser API client"]
  UI --> Crypto["Browser crypto and fragment codec"]
  API --> Limits["Shared format and limits"]
  Crypto --> Limits
  API -->|same-origin JSON| Netlify["Create and reveal functions"]
  Netlify --> Handlers["Request handlers"]
  Sweep["Scheduled function"] --> Handlers
  Handlers --> HTTP["HTTP envelope"]
  Handlers --> Validation["Request validation"]
  Handlers --> IDs["ID and expiry"]
  Handlers --> Logging["Event logging"]
  Validation --> Limits
  Validation --> IDs
  IDs --> Crypto
  Netlify --> Store["Store adapter"]
  Sweep --> Store
  Handlers -->|injected store contract| Store
  Store --> IDs
  Store --> Crypto
  Store --> Blobs["Netlify Blobs or offline adapter"]
```

| Module | Responsibility and real callers |
|---|---|
| `public/index.html`, `public/s/index.html` | Create form and explicit reveal control. They load `main-create.js` and `main-reveal.js` respectively. |
| `public/404.html`, `public/css/app.css`, `public/favicon.svg` | Static fallback, shared form and result presentation, and site icon. CSS owns visual presentation for both pages. |
| `public/js/main-create.js`, `main-reveal.js` | Bind browser services to the controllers. The reveal entry reloads a tab after its fragment changes. |
| `public/js/create-page.js` | Owns sender form state, UTF-8 counter, copy and reset, and share-link construction. Uses `crypto.js`, `api.js`, and `limits.js`. |
| `public/js/reveal-page.js` | Owns user-triggered redeem, plain-text display, clipboard and address-bar cleanup. Uses `crypto.js` and `api.js`. The page harness also calls this controller. |
| `public/js/api.js` | Owns browser request fields, fetch options, expected reply shapes and error classification. Both controllers call it. It makes one POST per invocation. |
| `public/js/crypto.js` | Web Crypto AES-GCM, fixed-size plaintext padding, HKDF verifier derivation, base64url and fragment codec. The pages use its crypto operations. Server IDs and claims use only its byte encoder. |
| `public/js/limits.js` | Wire version, text and byte limits, lifetimes, encoding shapes, and domain-separation labels. It supplies browser crypto and API validation plus server validation and ID rules. |
| `netlify/functions/create.mjs`, `reveal.mjs`, `sweep.mjs` | Bind request or schedule entry points to handlers and strongly consistent stores. The first two own their path, method and rate-limit declarations. The sweep owns the hourly schedule. |
| `src/server/handlers.js` | Orchestrates storage and logging via injected dependencies. Create retries only an ID collision, once. Reveal checks the verifier and delegates consumption. Sweep passes counts through and logs the outcome. |
| `src/server/http.js` | Owns API headers, method and content checks, bounded JSON reading, and the fixed server error envelope. Handlers and validators depend on it. |
| `src/server/validate.js` | Checks exact create and reveal input shapes using the shared format and server ID rules. Projects the accepted fields. |
| `src/server/ids.js` | Creates IDs with an expiry and random suffix. Handlers, the store, and operator purge selection use its expiry routines. |
| `src/server/store.js` | Owns storage keys, storage context selection, claims, expiry cleanup, and intake policy. Handlers call its interface. Functions and offline check harnesses supply the backing adapter. |
| `src/server/log.js` | Owns structured event fields and one-way ID tags. Runtime handlers emit events. Offline harnesses provide an in-memory sink. |
| `src/server/memory-blobs.js` | In-process implementation of the store operations needed by the app. Used by page and handler checks and local-server memory mode. |
| `public/_headers`, `public/.well-known/security.txt`, `SECURITY.md` | Static response policy and disclosure metadata. `http.js` separately owns the function response policy. |

The application import graph is acyclic. The shared format has no imports. The server's encoder dependency currently reaches a browser-named module. The local server loads the platform functions in emulator mode. Documentation, tests and tooling depend on application modules. Application modules have no dependency on those layers.

## Contracts and state owners

| Boundary | Contract and owner |
|---|---|
| Sender to server | `POST /api/secrets` carries `{ v, ciphertext, iv, ttl, verifierHash }`. A successful reply is `201 { id, expiresAt }`, with expiry in whole epoch seconds. The page puts the returned ID and its local key in the fragment of `/s/`. |
| Recipient to server | `POST /api/secrets/reveal` carries `{ id, verifier }`. A successful reply is `200 { v, ciphertext, iv }`. The ciphertext and key are combined in the recipient's browser. The fixed `404 { error: "not_found" }` covers all unavailable-note reasons. |
| Browser errors | The client normalizes confirmed refusals and rate limiting, then maps transport or unusable-reply outcomes to fixed text. It leaves retry to the user. Both pages write messages as text. |
| Browser state | The form, result, address-bar fragment and clipboard are browser-owned. The app has no local-storage or service-worker state. Clipboard writes follow an explicit click. |
| Durable records | `s/<id>` stores the version, ciphertext, IV and verifier hash. The claim layer owns `c/<id>`. Read eligibility expires according to the ID clock. Physical cleanup happens on reveal or when the sweep removes old records. There is no application cache or note backup. |
| Intake and ownership | `meta/closed` belongs to the operator. `meta/brake` belongs to the sweep. Intake gates create independently of reveal. Operator commands are outside the anonymous application routes. |
| Authorization | The public create route accepts eligible requests within intake and platform rate constraints. Redemption verifies possession of the link-derived verifier before claiming the stored record. No application identity or session is issued. |
| Environment and logs | The deploy context selects production or non-production storage. The runtime emits fixed event names and allowed metadata. The docs describe retention and operator actions. Tool paths are resolved through CLI-specific overrides, without application configuration in browser storage. |

## Toolchain and evidence owners

| Module or files | Responsibility and callers |
|---|---|
| `package.json`, `package-lock.json`, `.nvmrc`, `Makefile`, `.editorconfig`, `.gitattributes`, `.gitignore`, `LICENSE` | Node and reproducible dependencies, command aliases, repository conventions and licensing. `Makefile` forwards to project commands. |
| `netlify.toml`, `.github/workflows/ci.yml`, `.github/rulesets/main.json`, `eslint.config.js`, `.gitleaks.toml` | Build/deploy layout, CI arrangement, proposed branch policy, lint rules and secret-scan settings. Hosted policy is an owner-controlled surface. |
| `demo.mjs`, `scripts/security-checks.mjs`, `scripts/readme-facts.mjs`, `reports/security-checks.{md,json}` | Demo coordinates existing tests, checks, and report/README drift. The two reports are generated evidence for the earlier run. README facts derive from code, lockfile and that report. |
| `scripts/lib/cli.mjs`, `tool-results.mjs` | Shared tool invocation and rendering, plus separate interpretation of each tool's result protocol. The scanner adapters and operations commands use these helpers. |
| `scripts/lib/headers-file.mjs`, `policy.mjs` | Reads static header declarations and evaluates declared policies. The local server uses the reader. The security-check and policy-test tools use the validators. |
| `scripts/lib/page-harness.mjs` | Joins real markup and controllers with jsdom and real handlers with MemoryBlobs. Page tests and historical evidence checks call it. |
| `scripts/local-server.mjs`, `browser-check.mjs` | Local routing with platform-emulator and in-memory modes. The Chromium driver and local-server tests exercise that routing. |
| `scripts/audit-deps.mjs`, `scan-secrets.mjs`, `lint-workflows.mjs`, `race-probe.mjs` | Separate verification tool entry points. The demo and CI assemble applicable tools. The stand-alone race probe also uses the storage adapter. |
| `scripts/deploy.mjs`, `live-check.mjs`, `purge.mjs` | Owner-operated release, external verification and maintenance surfaces. Pure status classification and purge selection have tests. |
| `test/crypto.test.js`, `validate.test.js`, `handlers.test.js`, `store.test.js` | Format round trips, request contracts, handler orchestration and store behavior. |
| `test/pages.test.js`, `local-server.test.js`, `previous-deploy.test.js`, `contracts/client-response.test.js` | Page, local adapter and status-classification checks. The separate client response contract uses real handlers and an in-process fetch adapter. |
| `test/hygiene.test.js`, `lint.test.js`, `policy.test.js`, `security-checks.test.js`, `tool-results.test.js`, `test/fixtures/` | Repository metadata, tool and policy checks, with existing controls and stub results. Fixture families were inventoried by path for this pass. |
| `README.md`, `DIRECTION.md`, `docs/threat-model.md`, `docs/operations.md`, `docs/deploy.md` | User-facing overview, decisions and historical evidence, trust boundaries, operational ownership and owner release instructions. |

The inventory covers the tracked first-party files at the base, with related non-code assets grouped by purpose. A local import check examined 47 tracked JavaScript modules outside the fixture directory and found no literal-relative-import cycles. Computed imports and HTML entry points were traced from source. The [progress record](architecture-progress.md) gives the current verification scope and the [task pool](architecture-pool.md) identifies duplication, alternatives and evidence needed for another batch.
