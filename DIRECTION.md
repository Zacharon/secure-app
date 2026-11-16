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
| One-time read by a claim marker: create-only write, read back, then delete | Read then delete. Compare-and-swap on the record's ETag | Blobs has no atomic "read and delete". The create-only write is the strongest primitive it documents. The ETag route needs a read ETag that the local Blobs server does not return, so it could not be tested here |
| Read the claim back after writing it | Trust the create-only write alone | The local Blobs server's create-only write is not atomic, and a probe showed several readers winning. The read-back is a second gate in case the hosted store is weaker than documented. Section 4 has the measurements |
| Fail closed: a secret may be lost unread, never read twice | Retry until delivered | For a secret, a second reader is worse than a lost message |
| Reveal is a POST with the id in the body, after a click | GET on the link consumes it | Link scanners and chat previews fetch links. A GET that consumed the secret would let them burn it. A body also keeps ids out of URL logs |
| Same 404 for never-issued, expired and already-read | Tell the reader which | The endpoint does not confirm which ids were once real. The page text still tells the reader what the possibilities are |
| Refuse browser requests that are not same-origin, using `Sec-Fetch-Site` | Compare the `Origin` header with the request URL | Whether a Netlify function sees the public URL in `request.url` could not be checked before a deploy. A wrong guess would have broken the live site. `Sec-Fetch-Site` needs no knowledge of the URL |
| Security headers for static files in `public/_headers` | `[[headers]]` in `netlify.toml` | The format is simple enough to read with a few lines of code, so the tests can judge the real file without a TOML dependency |
| API headers set in code | Rely on `_headers` | Netlify's documentation says custom headers do not apply to function responses |
| `Cache-Control: no-store` on everything | Cache static assets | The site is tiny. No-store also keeps a revealed secret out of the back-forward cache |
| Rate limits declared in each function's `config` | An application-level counter in Blobs | Netlify's free plan allows two code-based rules, per IP. That is exactly the two endpoints. A counter in an eventually consistent store would be weaker and would cost a write per request |
| Storage cap enforced by the hourly sweep, plus a manual kill switch using the same flag | Count stored secrets on every create | Listing the store on every request is expensive. The cost is that the cap lags by up to the sweep interval, which the threat model states |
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
