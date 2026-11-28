# Burn Note architecture progress

Branch `arch/normalize-20261127` starts at `b7ede54abce555f2c1f179f08257e5c92be65f22`. The canonical `main` checkout was clean at that revision before and after the implementation batch. The [architecture map](architecture.md) covers its tracked first-party system. [DIRECTION.md](../DIRECTION.md#2-decisions) records the choice and alternatives. The [task pool](architecture-pool.md) tracks evidence and owner decisions for remaining work.

## Browser response handling

Implementation commit `7c60b7d8eb5c943240a863293ec91c58ad9de05a` is a local candidate. The browser API client now owns success-reply checks and normalizes errors to fixed codes. Both page controllers present uncertainty after incomplete or lost replies. The create page labels the deadline as expiry, and the reveal prompt describes link consumption. Server request validation uses the same encoding predicate as the response client.

The two public routes, their input and output fields, supported lifetimes, fragment format, v1 cryptography, verifier authorization, stored record format and event schema are preserved. Create and reveal stay user-initiated, and each API call sends one request. Reverting the commit restores the previous client presentation and parser without a data migration.

| Check | Result |
|---|---|
| Baseline, `node --test test/client-response.contract.mjs` before the client changes and final test-file move | **FAIL, 2 of 5 passed.** Incomplete create and reveal replies were accepted. A service message was retained as an error code. The normal create/reveal and lost-create behaviors passed. |
| Baseline replay with the final test file and the base revision of `public/js/api.js` loaded through a Node module hook | **FAIL, 2 of 5 passed.** The same three failures occurred without editing either checkout. |
| `node --test test/contracts/client-response.test.js` | **PASS, 5 of 5.** Uses generated encryption on invented text and in-process transport through real handlers and MemoryBlobs. Checks normal one-time delivery, stored field names, transport interruption, incomplete replies, known refusals and fixed fallback codes. |
| Existing allowlisted cases in `test/crypto.test.js` and `test/validate.test.js` | **PASS, 6 of 6.** Plaintext round trip, maximum byte-length round trip, leading BOM round trip, valid create body, ID format and ID-based expiry. Other cases were excluded by exact test names. |
| Direct controller smoke with Node EventTarget and in-process fetch stubs | **PASS, 2 cases.** A lost create reply left the input in the form and produced no link. An incomplete reveal reply displayed no note. Both reported uncertainty and made one request. This ran the controllers with injected browser-service substitutes. |
| Changed JavaScript syntax and Git whitespace | **PASS.** `node --check` on edited JavaScript and `git diff --check`. |
| Selected benign jsdom page cases and ESLint | **NOT RUN.** Locked dependencies were absent. `npm ci --offline --ignore-scripts --no-audit --no-fund --logs-max=0` failed with `ENOTCACHED` for `when-exit@2.1.5`. The partial dependency tree was removed. |
| Full test/demo entry points, security controls, scans and browser checks | **NOT RUN.** The approved checks use benign local contracts and exclude vulnerability reproduction and scanning. Existing generated reports record their original runs. The new narrow contract lives outside the report runner's root test glob. |
| Hosted and owner-operated paths | **NOT RUN.** No cloud, CI, hosted store, or deployment evidence was collected. |
| Independent review | **NOT RUN.** The assignment restricts new workers. Historical reviews of the base do not cover the browser response changes. |

The exact selection for the existing tests was:

```sh
node --test --test-name-pattern '^(round trip returns the original text|a secret of exactly the maximum size round trips|regression: a secret that starts with U\+FEFF comes back unchanged|a well-formed create body is accepted and returned field by field|a new id carries its expiry and 16 bytes from the CSPRNG|expiry is judged from the id alone)$' test/crypto.test.js test/validate.test.js
```

The two existing browser controls and the documented API share the same request fields, handlers and store. The contract check establishes the API path in process. End-to-end equivalence with the real page remains partial, as do combined shared-state and authorization acceptance. Controller behavior has local smoke evidence. Keyboard and real-browser usability were not run. The app deliberately has no account principal or receipt store. This batch adds no new write capability, retry key, automatic retry or recovery promise. It records an uncertain result when it cannot establish an existing operation's outcome.

## Next eligible work

The task pool records each deferred migration and the required evidence. The immediate verification needs are a locked offline dependency set for the selected page tests and lint, plus independent review of the candidate. Changes to the record protocol, hosted storage, deployment and owner controls remain outside this pass.
