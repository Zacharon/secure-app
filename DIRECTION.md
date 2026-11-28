# Direction

How this repository came to be: what was asked for, what was decided and why, what went wrong on the way, and how each claim in the README can be checked.

## 1. Goal brief

The owner's definition, verbatim:

> End-to-End Secure App: Build a real application with a live URL and a README explaining how you secured it across the software development lifecycle (SDLC).

The owner's rules for the build: keep it simple, document everything, use free tools, include a diagram, say what was not run, and give every protection claim a negative control. Deploying is the owner's decision, so this repository stops one step short of a live URL and says so.

## 2. Decisions

| Decision | Alternatives | Why |
|---|---|---|
| The app is a one-time secret link | A notes app, a URL shortener, a to-do list | It has a real security property at its centre, it is small, and its threat model is interesting: an anonymous public service that stores other people's secrets |
| Encrypt in the browser with the Web Crypto API, AES-GCM, key in the link fragment | Encrypt on the server. A password the two people agree on | The server then never holds anything worth stealing. AES-GCM also detects tampering. A password is listed under next steps |
| Pad every secret to one size | Store ciphertext at its natural length | The server learns nothing from length, and the server can demand one exact ciphertext length, which stops the endpoint being used to store files |
| Put the expiry time inside the id | Keep expiry in a metadata field | An expired or impossible id is refused with no store read. Changing the expiry part of a real id just makes a key that matches nothing |
| One-time read by a claim marker: create-only write, read back, recheck expiry and presence, then delete. Markers kept for a grace period after expiry | Read then delete. Compare-and-swap on the record's ETag | Blobs has no atomic "read and delete". The create-only write is the strongest primitive it documents. The ETag route needs a read ETag that the local Blobs server does not return, so it could not be tested here. The recheck and the grace period were added after the cross-vendor review (section 4) |
| Read the claim back after writing it | Trust the create-only write alone | The local Blobs server's create-only write is not atomic, and a probe showed several readers winning. The read-back is a second gate in case the hosted store is weaker than documented. Section 4 has the measurements |
| Fail closed: a secret may be lost unread, never read twice | Retry until delivered | For a secret, a second reader is worse than a lost message |
| Reveal is a POST with the id in the body, after a click | GET on the link consumes it | Link scanners and chat previews fetch links. A GET that consumed the secret would let them burn it. A body also keeps ids out of URL logs |
| Same 404 for never-issued, expired, already-read and wrong-verifier | Tell the reader which | The endpoint does not confirm which ids were once real. The page text still tells the reader what the possibilities are |
| A redemption verifier: HKDF-SHA256 from the key under its own label; the browser sends its SHA-256 at create and the verifier itself at reveal; the server compares hashes in constant time before claiming | Document that an id alone can burn a secret. A checksum in the fragment | The orchestrator asked for this if it was a small change; it was (one function in the browser, one comparison on the server, one extra field each way). It stops an id alone from burning a secret, and it also stops a mistyped key from burning one, which a checksum would only catch in the browser. The encryption key is untouched, so the inherited crypto stayed as it was |
| Refuse browser requests that are not same-origin, using `Sec-Fetch-Site` | Compare the `Origin` header with the request URL | Whether a Netlify function sees the public URL in `request.url` could not be checked before a deploy. A wrong guess would have broken the live site. `Sec-Fetch-Site` needs no knowledge of the URL |
| Security headers for static files in `public/_headers` | `[[headers]]` in `netlify.toml` | The format is simple enough to read with a few lines of code, so the tests can judge the real file without a TOML dependency |
| API headers set in code | Rely on `_headers` | Netlify's documentation says custom headers do not apply to function responses |
| `Cache-Control: no-store` on everything | Cache static assets | The site is tiny. No-store also keeps a revealed secret out of the back-forward cache |
| Rate limits declared in each function's `config` | An application-level counter in Blobs | Netlify's free plan allows two code-based rules, per IP. That is exactly the two endpoints. A counter in an eventually consistent store would be weaker and would cost a write per request |
| An hourly intake threshold set by the sweep, on its own key, separate from the owner's switch | Count stored secrets on every create. One shared flag | Listing the store on every request is expensive. The cost is that the threshold lags by up to the sweep interval and overshoots, which the threat model and the README state. The shared flag let a sweep undo the owner's switch (section 4) |
| Store chosen by deploy context: production uses `secrets`, anything else `secrets-nonproduction` | One store for all deploys | Netlify's site-wide store is shared by every deploy, so a draft would otherwise run its code against real secrets. The context comes from `context.deploy.context`, documented in Netlify's Functions API reference. A missing or unknown context gets the non-production store |
| A committed branch ruleset, not applied | Leave the gate advisory | Without a ruleset a red CI run blocks nothing. Applying it needs the published repository, which is the owner's step |
| Scanner results judged by exit status and report together, with a distinct exit code asked of gitleaks | Parse the report and ignore the exit | gitleaks exits 1 on a fatal error, which is also its default "leaks found" exit. Section 4 has the failure |
| An owner purge by expiry range, plan-only by default | Leave junk to expire | A filled store keeps intake closed for up to the longest lifetime. Ids carry their expiry, so the purge needs nothing but the key list |
| `scripts/deploy.mjs` runs `npm ci --ignore-scripts` before testing and deploying | Deploy whatever `node_modules` holds | The CLI bundles from the local `node_modules`, which may have drifted from the lockfile |
| Logger writes only fields on a fixed list | Log freely and review | A secret cannot reach the log through a careless call |
| Disclosure through GitHub private vulnerability reporting | An email address | The brief rules out a personal email |
| Hosting on Netlify: static CDN, Functions, Blobs | A VPS. Cloudflare Workers. Vercel | Named in the brief. Free tier, and the only state is a key-value store |
| No frontend framework, no bundler | React, Vite | Two pages. Plain ES modules are what the browser runs, so what is reviewed is what is served |
| Node's built-in test runner | Jest, Vitest | No dependency |
| `demo.mjs` as the entry point | The brief's `demo.py` | Substitution: the brief's technical rules assume Python. This project is JavaScript, so `node demo.mjs` replaces `python demo.py`, `npm ci` into a local `node_modules` replaces a virtual environment, and `node --test` replaces pytest. Nothing is installed globally. A thin `Makefile` calls the same commands |
| `.nvmrc` says Node 24. `engines` allows 22.13 and up | Pin 22 | Netlify's documentation names Node 24 as the functions default. The dependency needs 22.12 or newer. Local runs used 24.16 |
| Handlers tested directly, plus a small local server, instead of `netlify dev` | Install `netlify-cli` | The CLI is a large install for a machine short on memory and disk. The Blobs package ships its own local server, which is what Netlify's dev tools use, so the real client is still exercised |
| `npm audit` as the dependency gate in CI | Trivy in CI | It needs no third-party action or download. Trivy was run locally as a second opinion |
| gitleaks and actionlint installed in CI by version and SHA-256 | Their GitHub Actions | Fewer third-party actions to trust. The checksums were read from the release metadata with `gh api` |
| actionlint's shellcheck and pyflakes passes switched off | Leave them on | They run only where those tools are installed, so the result would differ between this machine and CI |
| Only two actions, both pinned to a commit SHA | Tags | A tag can be moved. SHAs were looked up with `gh api repos/<owner>/<repo>/git/ref/tags/<tag>` |
| `npm ci --ignore-scripts` in CI | Plain `npm ci` | A dependency's install script is code execution at install time. The fresh-clone run in section 5 used the same flag |
| The Netlify build command is `node demo.mjs` | No build command | A failing test then blocks a deploy. Not verified until a build runs there |
| CI does not deploy | Deploy from CI with a token | The owner deploys by hand, so CI holds no credential worth stealing |
| A real-browser check kept out of `demo.mjs` and CI | Put it in CI | It needs a browser, and whether headless Chrome starts on a GitHub runner without extra flags could not be tested here. It was run by hand with Edge |
| Fixture lockfile stored as `package-lock.fixture.json` | `package-lock.json` in the fixture folder | Scanners and GitHub's dependency alerts look for the standard name and would report the deliberate flaw as this project's |
| Secret-scan fixture uses a made-up generic API key | A provider-format token | A realistic provider token can trip GitHub push protection when the owner publishes |
| Browser API client validates success replies and uses fixed errors | Leave the pages to infer success from parsed JSON. Give each page its own parser. Retry automatically. | The client already owns POST and JSON handling. One parser lets both pages handle incomplete replies consistently. A lost reply can follow a real write or consume, so the client reports uncertainty and sends no automatic retry. |

### Dependencies and tools

| Name | Version | Kind | Why |
|---|---|---|---|
| `@netlify/blobs` | 11.1.9 | Runtime | Client for the store. Also provides the local `BlobsServer` used in tests |
| `eslint`, `@eslint/js`, `globals` | 10.15.0, 10.0.1, 17.14.0 | Development | Lint, including the bans on HTML-parsing DOM calls |
| `jsdom` | 31.0.1 | Development | Runs the real pages in tests and parses HTML for the page check |
| Node.js | 24.16.0 here | Runtime and tests | |
| gitleaks | 8.30.1 | External tool | Secret scan |
| actionlint | 1.7.12 | External tool | Workflow lint |
| Trivy | 0.76.2 | External tool, local only | Second opinion on the lockfile |
| `actions/checkout` | v7.0.1 | CI action | |
| `actions/setup-node` | v7.1.0 | CI action | |
| Microsoft Edge | 157 | Local only | Real-browser check |

The versions of the four packages and the single runtime dependency were chosen by the previous builder (see section 4). They were kept.

## 3. Corrections

> **Status: no owner review of this code yet.** This repository was built by an AI agent from the brief above in one autonomous run. Entries below are real or absent. The owner adds entries as they review.

## 4. What the AI got wrong

This repository was built in two AI sessions. The first was cut off by a usage limit. The second took over from its files without its conversation.

### What was inherited

`package.json` and `package-lock.json` with pinned versions, an installed `node_modules`, `.editorconfig`, `.gitattributes`, `.gitignore`, `.nvmrc`, `LICENSE`, and two source files: `public/js/crypto.js` and `public/js/limits.js`. Every other folder was empty. There were no tests, no server code, no pages, no documents and no commits.

Both inherited source files were read and kept unchanged. The tests written for them in the second session pass, and nothing in them was found broken. One thing the first session left undone, not wrong: `package.json` had no scripts, so nothing could be run.

### Failures in the second session

1. **Assumed the local store's create-only write was atomic. It is not.** The first version of `consume` wrote a claim marker with `onlyIfNew` and trusted the result. A probe with 12 simultaneous readers against the `BlobsServer` from `@netlify/blobs` showed 9 to 12 of the 12 getting the ciphertext, in five rounds. Reading that server's source confirmed why: it checks for the file and writes it in separate steps. A read-back of the claim was added.
2. **The read-back narrows that race and does not close it.** Three later runs of `node scripts/race-probe.mjs`, 10 rounds of 12 readers each, against that same local server:

   | Run | Claim and read-back, winners per round | Claim only, winners per round |
   |---|---|---|
   | 1 | 1 1 1 1 1 1 1 1 1 1 | 8 9 11 11 11 12 10 9 3 10 |
   | 2 | 1 1 1 1 1 1 1 1 1 1 | 12 9 9 8 10 5 10 11 12 7 |
   | 3 | 1 1 1 1 1 1 1 1 2 1 | 8 10 7 8 11 7 10 8 7 8 |

   Run 3 had a round with two winners. So on a store without an atomic create-only write, the real code still allows a double read. Whether Netlify's hosted store is such a store is not known. The threat model and the README say this.
3. **The second probe run did not finish in three minutes.** The Blobs client waits five seconds before retrying a failed request, and the local server fails some simultaneous writes. The probe now sets the library's own test switch for short retries and counts store errors.
4. **The deploy script's plan mode started the Netlify CLI.** It ran `netlify --version` to see whether the CLI was installed. A Netlify CLI is installed on the build machine, so the test suite started it once, and that one test took 37 seconds. Nothing was deployed, logged in or linked. Plan mode now looks for the file on PATH and runs nothing.
5. **The real-browser run found what the jsdom tests could not.**
   - Pasting a second secret link into a tab that already showed a revealed secret changed only the fragment, so the page did not reload and the old secret stayed on screen. Fixed with a reload on `hashchange` in `public/js/main-reveal.js`.
   - A click that arrived before the module script had loaded did nothing. Both action buttons now start disabled in the HTML and are enabled by the script.
   - The check itself was wrong twice: it counted DevTools' own record of the URL fragment as "the key was sent", and it counted the 404 that a dead link is supposed to produce as a console error. The key check now also uses what the server received.
6. **A check of the workflow rules counted a word in a comment.** The fixture's own comment mentioned `pull_request_target`, giving four violations where three were expected. Comment lines are now skipped.
7. **First full test run: 5 of 92 failed.** Two were real mistakes in tests: a pattern meant to find drive-letter paths also matched regular expressions in the source, and an expected list was in the wrong order. Three failed because documents they read did not exist yet.
8. **Scripted text replacements failed silently four times**, leaving a file unchanged or, once, with a syntax error that made a whole test file fail to load. Each was caught by the next test run and redone by hand.
9. **The JSON output of the browser check was mixed with function log lines**, because the logger captured `console.log` when the module loaded. The default sink now looks it up at call time.
10. **Diagram labels that began with a number and a full stop** can be read by Mermaid as a list. They were rewritten. The diagrams have still not been rendered: see "Not verified" in the README.

### Round 2: findings from an independent review by another AI vendor

An independent review by a GPT model returned six findings, all marked confirmed. Each was reproduced here before it was fixed. All are fixed, each with a regression test that fails on the old code. None is an owner correction, so none is in section 3.

1. **Two successful reveals were possible even with an atomic claim** (major). A reader that read the ciphertext just before expiry and stalled could claim again after another reader had won, the id had expired and a sweep had removed the first claim. Reproduced before the fix against the real handlers and the in-memory store: reader A 200, reader B 200, both decrypting. Fix: `consume` in `src/server/store.js` checks expiry and the ciphertext's presence again after winning the claim, and `sweep` keeps claim markers for a grace period after expiry. Regression tests: "regression: a reader paused across another read, the expiry and a sweep gets 404" and its negative control in `test/handlers.test.js`, and check SC-21. After: reader A 404, reader B 200.
2. **The sweep could undo the owner's kill switch** (major). It read the one intake flag, then overwrote or deleted it. Reproduced: with the flag at `full`, the owner setting `closed` while the sweep was paused left intake `open`. Fix: the owner's switch (`meta/closed`) and the sweep's brake (`meta/brake`) are separate keys, and the sweep never touches the owner's. Regression test: "regression: the owner closing intake during a sweep that lifts the brake stays closed", and SC-16. After: `closed`.
3. **A failing scanner could pass the gate** (major). Both wrappers ignored the exit status and read empty output as "no findings". Reproduced with the scan of the real project stubbed to exit 2 and the fixture scan left real: secret scan PASS, workflow lint PASS. My first stub, which broke every call, did fail the gate, because the negative control then found nothing; the reviewer's narrower case is the one that mattered. Also found: gitleaks exits 1 on a fatal error, the same code it uses by default for leaks, so the two could not be told apart. Fix: `scripts/lib/tool-results.mjs` accepts "clean" only on the documented success exit with a well-formed empty report, and treats anything else (other exits, signals, spawn errors, missing or contradictory reports) as ERROR. gitleaks is asked to use exit 42 for leaks. `npm audit` got the same treatment. Regression tests in `test/tool-results.test.js`, including "regression: the secret-scan gate fails when the real scan exits 2, even with a working control". After: both gates FAIL with ERROR on the real scan.
4. **The "storage cap" was an hourly threshold, not a bound** (minor). With the count at the threshold and intake still open, the next create was accepted. Not a code defect: the wording overstated it. Fix: renamed to "hourly intake threshold" in code, facts and documents, and the README and `docs/operations.md` now state the overshoot, a failed sweep leaving the previous state, delayed deletion, and that one patient client under the rate limit fills it alone (time computed in the facts table).
5. **Knowing the id alone burned a secret** (minor). Reproduced: an id-only reveal returned 200 and the real recipient then got 404. Fix: the redemption verifier (decision above): `redemptionProof` in `public/js/crypto.js`, `verifierMatches` in `src/server/handlers.js`, the `verify` option of `consume`, and both request shapes in `src/server/validate.js`. Regression tests: "regression: an id alone, or a wrong verifier, cannot burn a secret" and SC-22, with a fixture store that skips the check as negative control. After: id alone 400, wrong verifier 404, nothing claimed, the right verifier 200.
6. **Following the post-deploy instructions would break the checks** (minor). Adding the `Canonical:` line gave `security.txt` three absolute URLs where SC-13 counted for two, and putting the real URL in the README tripped a blanket "no netlify.app URL" assertion. Fix: `checkSecurityTxt` now validates RFC 9116 fields (approved names, https URLs, Canonical naming a security.txt, no URL in comments), `checkServedOrigins` replaces the count, and the README carries explicit `deployment-status` and `ci-status` markers that `checkReadmeStatus` compares with the text. Regression tests: "the post-deploy security.txt, with the Canonical line docs/deploy.md asks for, passes both checks" and "README status markers: the owner's post-deploy edit passes and a half-done one fails" in `test/policy.test.js`.

Also from that review, stated now in the README's known limits: the AES-GCM additional data binds only the format string, not the id or lifetime, so a ciphertext can be posted again under a new id. "Zero-knowledge" was used loosely in the README; it is now called loose wording where it appears. From another agent's reading of the README: the title and the Release and Operations rows read as operating facts for a site that was never deployed. The title changed, and the SDLC table has a status column.

### Round 2: findings from the threat-model pass

A separate threat-model pass, which modelled this repository at commit `17885e6`, found five more. Each was checked here first.

- **F-SA-1, medium: draft and superseded deploys run their own code against the one production store.** Confirmed from Netlify's documentation: site-wide stores are shared across deploys, and every deploy keeps a permalink. Fixed in part. `storeNameForContext` in `src/server/store.js` sends every non-production context to a separate store (SC-17 and "only the production deploy context uses the production store"). That does not cover an earlier *production* deploy, which still reports "production" from its permalink; for that, `docs/operations.md` now says to delete every deploy a fix replaces, `docs/deploy.md` says Deploy Previews must stay off if the site is linked to GitHub, and `live-check --previous <permalink>` reports whether an old deploy's API still answers ("the live-check script reports an earlier deploy whose API still answers"). The rate limit aggregates by IP and domain, so each permalink domain is a fresh budget; that is documented, not fixed. All of it is unverified until deployed.
- **F-SA-2, low: the deploy bundled whatever `node_modules` held.** Confirmed by reading `scripts/deploy.mjs`. Fixed: a confirmed deploy runs `npm ci --ignore-scripts`, then `node demo.mjs`, then `netlify deploy`; plan-only stays the default. The confirmed path has not been run.
- **F-SA-3, low: a key with one wrong character passed the shape check, and the page burned the secret before failing to decrypt.** Confirmed: the old page test asserted exactly that outcome as correct, and threat T18 was marked Mitigated. With the verifier, a wrong key gives a wrong verifier and the server refuses without claiming. Regression test: "reveal page: a mistyped key is refused by the server and does not burn the secret". T18 is corrected. Writing that test caught my own mistake: changing the key's last character from A to B changes only two padding bits, so it decodes to the same key and the reveal succeeded. The test now changes the second-to-last character.
- **F-SA-4, low: a few addresses at the per-IP limit fill the threshold inside an hour, and junk with the longest lifetime keeps intake closed until it expires.** Confirmed by arithmetic, now computed in the README facts table. Fixed with `scripts/purge.mjs`, which deletes stored secrets by expiry range and never claim markers, plan-only by default. Test: "purge selects stored secrets by expiry range and never claim markers". The CLI calls it makes have not been run, and the JSON shape of `netlify blobs:list --json` it reads has not been seen.
- **F-CB-4: the CI gate blocked nothing without a branch ruleset.** Confirmed. Added `.github/rulesets/main.json` (active on the default branch, no bypass, no deletion or force push, pull requests, the `verify` job required as reported by the GitHub Actions app), `checkRuleset` in `scripts/lib/policy.mjs` with a fixture it must reject, and SC-18. The GitHub Actions app id was looked up with `gh api apps/github-actions`. **Not applied**: the command is `gh api --method POST repos/Zacharon/secure-app/rulesets --input .github/rulesets/main.json`, to run after the repository is published.

### Mistakes of my own in round 2

- A scripted edit of `scripts/lib/policy.mjs` wrote real carriage returns and broken regular expressions into the file. I removed the damaged tail and rewrote it from a file. Three more scripted replacements did not match and stopped before writing; each was redone with the editor.
- `scripts/race-probe.mjs` built ids by hand whose expiry field decoded to 2017. That was harmless until `consume` started checking expiry, and then every probe read would have missed. It now uses real ids. One run after the round 2 changes, 10 rounds of 12 readers on the local Blobs server: the real code had 1 winner in every round; the claim-only fixture had between 6 and 11. That does not cancel the earlier double winner in section 4, item 2: the probe is timing-dependent and the local server's create-only write is still not atomic.
- I made the same padding-bit mistake a second time, in the server-side id-alone test: it changed the verifier's last character, which passes whenever that character is "A". It failed once in the full run right before a commit, about one run in 32 by the odds, and blocked the commit. It now changes the second-to-last character. The server accepts both spellings of the same 32 bytes, which is harmless: they are the same verifier.
- Store tests called `consume` without a clock and fell back to the real date, after the fixed test clock's ids had expired. They now pass the test clock.

### Round 3: findings from the cross-vendor re-review

The same reviewer re-checked round 2. Its report was cut off by its provider's content filter, but its last message said the round-2 regressions passed and named two new gaps. Both were reproduced here before they were fixed.

1. **A reveal stalled in the post-claim read could return the secret after expiry.** Round 2 put the expiry check after the claim but before the second read of the ciphertext. Reproduced with that read paused and the clock moved past expiry: a 200 that decrypted, 5 seconds after expiry. Only the reader that held the claim got it, so it was a release after expiry, not a second read. Fix: `consume` in `src/server/store.js` decides expiry once, after its last store call, with nothing awaited between that check and the return. The other early returns all release nothing (no record, wrong verifier with nothing claimed, claim held by another request, claim read back not ours), so none needs the clock. Regression test: "regression: a reveal stalled in the post-claim read past expiry gets 404", with "negative control: with expiry checked before that read, the same stall returns a decryptable 200" against a fixture of the round-2 order (`createExpiryBeforeReadStore`). Observed: before 200, after 404. The round-2 paused-reader tests still pass.
2. **`live-check --previous` treated failures as "gone".** It reported success for a 429, a 500, and a JSON error body with a space before the colon. The last one was my own escaping mistake from round 2: the regex was written to the file as `/"error"s*:/`, without its backslash. Fix: `classifyPreviousDeploy` in `scripts/live-check.mjs` parses the body with `JSON.parse`. "Live" means a JSON error code from the API's own vocabulary with the status that code always has, or a 200 carrying a ciphertext. "Gone" means a 404 whose body is not JSON. Everything else, including every 429 and 5xx, is "unknown", printed as UNKNOWN and not counted as a pass. Tests: `test/previous-deploy.test.js`, one per case (200, 404, 429 and 5xx, whitespace JSON, malformed and foreign JSON), plus "regression: the probe reports 429 and 500 as unknown and a whitespace JSON error as live" over real HTTP. Observed before: all three passed as "does not answer". After: 429 UNKNOWN, 500 UNKNOWN, spaced JSON live. That a deleted Netlify deploy answers with a plain 404 is an assumption, not verified.

### Round 4: findings from the cross-vendor re-review

A re-review of `17885e6..952043e` confirmed the core design under the documented assumptions and named four leftovers. Each was checked here first.

1. **A malformed 404 still counted as "gone"** (major). `classifyPreviousDeploy` treated any 404 whose body failed to parse as a deleted deploy, so a truncated `{"error":"not_found"` proved deletion, and the round-3 test endorsed that. I cannot identify Netlify's answer for a deleted deploy without having seen one, so "gone" can no longer be reported at all: the probe says live (FAIL) or UNKNOWN with a reason, and a non-JSON 404 is UNKNOWN with a note that it is the expected answer but unobserved. `docs/deploy.md` says to confirm deletion by hand and then teach the classifier the real answer. Tests in `test/previous-deploy.test.js`: "regression: malformed or foreign JSON is unknown, including a truncated 404", "no input of any kind is ever classified as gone", "regression: the probe reports 429, 500, a plain 404 and a truncated 404 as unknown, and never passes". Before: truncated 404 gone, pass. After: UNKNOWN, not a pass.
2. **npm audit validation was incomplete** (minor). Exit 0 with zero counts was accepted with the `vulnerabilities` records missing or non-empty, and negative counts passed. `auditReportProblems` in `scripts/lib/tool-results.mjs` now requires report version 2, non-negative safe-integer counts, a total equal to their sum, and records that agree with the counts level by level. The real project and fixture reports pass it. Tests: "regression: npm audit is clean only with a complete report whose records agree with its counts" and "regression: npm audit findings must agree with their records too", with the mocked reports rebuilt to the full shape. Before: those reports were clean. After: ERROR.
3. **The owner's post-deploy README edit still broke the suite** (minor). The transition test rewrote the real README, so once it said "deployed" the replacements did nothing and the test demanded violations from a valid file. Shown before the fix: with the README and `security.txt` edited as `docs/deploy.md` describes, 129 of 130 passed and that test failed. The transition cases now start from a fixed synthetic README, and "README status markers: the committed README is consistent" checks the real one separately. The same owner edit was then applied to a temporary copy and the full suite run against it; the result is in section 5.
4. **"Longest that junk can keep intake closed" was wrong** (minor). Expiry does not reopen intake; only the next successful sweep does, and failed sweeps leave it closed. Renamed to "Longest permitted unread lifetime", and the README, `docs/operations.md` and threat T15 now say that reopening needs a successful sweep after the junk expires.

Two notes from the same review are now in the README's known limits: a failed delete after a won claim still returns the secret to the winner and the claim stops any second winner, deliberately; and a previewer that has the full link and performs the POST redemption consumes the secret, so only passive fetches are safe.

### Review pass, 2026-11-20

A review pass over all six portfolio repositories (claims against evidence, then a code review) found two wording faults here, both in `docs/threat-model.md`. Neither changes the code or a result.

- "What each failure does" named the delete as step 4. In the numbered design above it, the delete is step 5.
- T08 said the server only ever receives ciphertext. It also receives the IV, the lifetime, the verifier's hash and, at reveal, the verifier. The README's table already said this exactly.

An independent review by another AI vendor in the same pass found four more, each checked here first:

- **Short-lived junk could outgrow the sweep while intake stayed open** (major). One address at the create limit makes 600 one-hour secrets an hour; one sweep deletes at most 400 keys; the brake counted only unread secrets, so it never closed while the expired backlog grew every hour. The brake now counts unexpired secret records plus the expired keys the run could not delete (`load` in `src/server/store.js`). Regression test: "regression: an expired backlog the sweep cannot clear in one run closes intake". With the old count it fails.
- **A secret starting with U+FEFF lost that character** (minor). `TextDecoder` drops a leading byte order mark by default, so the recipient got different text after the link was used. `decryptSecret` now passes `ignoreBOM: true`. Regression test: "regression: a secret that starts with U+FEFF comes back unchanged". Reproduced before the fix: 7 characters in, 6 out.
- **The preview-store claim reached further than the code** (major, wording). Choosing the store by deploy context is done by this repository's own functions, so it only holds while a deploy runs this code; a Deploy Preview runs a pull request's code, which can open any store on the site. The README row, `docs/deploy.md` and T26 now say that turning previews off is the control.
- **The non-production store is never swept** (minor, wording). The scheduled sweep runs on the published deploy and opens only the production store. `docs/deploy.md` and the README's known limits now say so and how to clear it.

A review of that repair by the same vendor found two sentences it had left behind: the facts table called the count "stored secrets" although it also counts expired claim markers, and the README, `docs/operations.md` and T15 still said the next successful sweep reopens intake, while the new regression test shows a sweep can leave enough backlog to keep it closed. Both now say what the code does.

A second review of the repairs asked for two more precise words: the count is of unexpired secret records (a record whose delete failed after a successful reveal is still one; the claim marker is meant to stop a second read of it, which rests on the hosted store's create-only write being atomic, not verified), and a below-threshold sweep lifts the automatic brake, while the owner's switch can still keep intake closed. The documents now say both.

A third review, after the sprint's repair cap, found the recovery sentences still tied to junk expiring and a sweep succeeding. In the follow-up round (2026-11-22) they were rewritten from the code: the first sweep whose count is below the threshold clears `meta/brake`; the count falls through deletion of expired junk or a purge; the brake is cleared before the sweep reads the intake status, so a sweep that fails after that has still cleared it; and the owner's switch still governs intake.

Noted and not changed: `scripts/deploy.mjs` passes the Netlify CLI path to a shell unquoted, so a `NETLIFY_BIN` path with a space would break the confirmed deploy. That path has never run and the owner sets the variable. The review re-ran `node demo.mjs` (133 tests and 22 checks before, 135 tests and 22 checks after), lint, the dependency audit, the secret scan over the tree and history, and the workflow lint, each with its negative control, and `npm run browser-check` with headless Edge 158 (10 of 10).

### Browser response pass

The narrow baseline accepted successful replies missing required fields and retained service response text in a client error. The local candidate validates replies at the client boundary and reports unconfirmed delivery without guessing whether the operation happened. The offline dependency install failed because a locked package was absent from the cache. The [architecture progress record](docs/architecture-progress.md) gives the before and after commands, limited local checks and review status.

## 5. Verification

Run from the repository root after `npm ci`. Observed results are from the build machine (Windows, Node 24.16.0) on 2026-11-16.

| README claim | Command | Observed |
|---|---|---|
| Every number in the facts table | `node scripts/readme-facts.mjs --check` | PASS. `node demo.mjs` runs the same check |
| The security checks pass, each with its control | `node demo.mjs` | All checks PASS. The count is in the facts table and in `reports/security-checks.json` |
| The test suite passes | `npm test` | All pass, none skipped. The count is in the facts table |
| The committed report is what the code produces | `node demo.mjs` then `git diff --exit-code -- reports/` | No difference |
| Lint, with its bans, passes | `npm run lint` | No findings. `test/lint.test.js` shows the unsafe fixture failing the same rules |
| No high or critical advisory in the dependencies | `npm run audit:deps` | Project: 0 critical, 0 high, 0 moderate, 0 low. Fixture: 1 critical, so the audit can fail |
| Same, second opinion | `trivy fs --scanners vuln --severity HIGH,CRITICAL .` with the lockfile, and the same on the fixture | Project: 0. Fixture: CVE-2021-44906, critical. Local only |
| No secret in the tree or the history | `npm run scan:secrets` with gitleaks on PATH or `GITLEAKS_BIN` set | Tree: 0. History: 0. Fixture: 1 finding, rule `generic-api-key` |
| The owner's documented post-deploy edit leaves the suite green | Back up `README.md` and `public/.well-known/security.txt`, apply the edits in `docs/deploy.md` steps 3 and 4, run `npm test`, restore | With the edit applied, 133 of 133 tests passed; before the round-4 fix the same edit gave 129 of 130, with the transition test failing. Both files were then restored |
| A failing scanner fails its gate | `node --test test/tool-results.test.js` | All pass. With the real scan stubbed to exit 2, the secret-scan and workflow-lint gates report ERROR and FAIL; before round 2 they reported PASS |
| The workflow is valid | `npm run lint:workflows` with actionlint on PATH or `ACTIONLINT_BIN` set | Workflow: 0 errors. Fixture: 2 errors |
| Actions pinned, token read-only | SC-18 in `node demo.mjs` | PASS. Fixture rejected |
| The pages work in a real browser and the browser enforces the CSP | `npm run browser-check` | Edge 157, headless, against the local server: 10 of 10 PASS, including an injected inline script and a request to another origin both blocked |
| The one-time read under simultaneous readers | `npm run probe:race` | See section 4, item 2. Timing-dependent |
| The deploy script deploys nothing unless told to | `node scripts/deploy.mjs` | Prints the plan and "Result: plan only" |
| A clone builds from nothing | Clone to a new folder, `npm ci --ignore-scripts`, `npm run lint`, `node demo.mjs`, `git diff --exit-code -- reports/` | Done once, from the commit before this row was filled in: install reported 0 vulnerabilities, lint clean, all tests and all checks PASS, report unchanged, working tree clean. The audit, secret scan and workflow lint also passed in the clone, each with its negative control. The clone was then deleted |

Claims about a deployed site have no command that can be run today. They are listed under "Not verified" in the README with the `live-check` step that will test each.

## 6. Out of scope

- Deploying, creating a Netlify project, or publishing the repository. These are the owner's steps.
- Accounts, sign-in, or any record of who sent what.
- File attachments. The service carries short text only.
- A passphrase on top of the link.
- Protection of the devices at either end, and of the channel the link travels over.
- Defence against the hosting provider or the hosting account holder.
- Alerting and monitoring. What to watch is written down in `docs/operations.md`, and nothing is set up.
- Any compliance claim.
- Browsers other than Chromium in the automated browser check.
