# Burn Note optimization tasks

| Task and callers | Options | Disposition |
|---|---|---|
| Browser response interpretation in `api.js`, both page controllers and server validation | Keep accepting all successful JSON, add checks to each page, or centralize reply parsing in the existing API client and reuse the encoding predicate. | Implemented in this worktree. See [DIRECTION.md](../DIRECTION.md#2-decisions) and [progress](architecture-progress.md). |
| Duplicate browser copy-result handling in `create-page.js` and `reveal-page.js` | Keep the handlers with their different selection and display behavior, or add a shared helper for the clipboard promise only. | Retain. The helper would leave all behavior decisions in the callers. |
| Repeated store binding in the three platform functions | Keep three visible bindings; use one adapter factory; or move binding inside handlers. | Keep visible bindings for now. Changing provider binding warrants emulator and independent review evidence. Keep the handlers independent of Netlify. |
| ID/fragment definitions and base64url encoding | Keep the definitions with shared format and crypto; derive patterns from common lengths; extract the pure encoder used by `crypto.js`, `ids.js` and `store.js`. | Defer. The fragment and server ID callers need a compatibility check across existing v1 data before moving ownership. An encoder extraction alone would add a file and a forwarding API. |
| Static and API header declarations | Preserve each response owner's declaration; generate both from one shared specification; or remove overlapping headers. | Retain. The policies differ, and Netlify serves the two response types through different owners. Compare through existing policy checks in an authorized run before changing either. |
| Local server, page harness and evidence harness | Keep the platform emulator and in-process adapters; share only the in-process dependency setup; or retire an adapter. | Defer. Browser, security-check and store tests exercise different properties. A removal needs caller-by-caller evidence, including the existing checks excluded from this run. |
| Route strings in the browser client, platform config and local tooling | Keep explicit route declarations and verify agreement; share constants across supported imports; introduce generated platform config. | Defer. Verify route drift through an offline contract before moving platform declarations. Preserve declarative policy checks and client paths. |
| README facts, historical reports and repository commands | Keep generated facts and reports; simplify the Makefile aliases; move checks under one runner. | Retain until there is evidence of a caller or workflow issue. The reports and README tie to the existing test set. The narrow client contract runs on its own entry point. |

## Owner decisions

| Decision | Evidence needed |
|---|---|
| Change the record protocol, cryptography, or link format | An explicit compatibility decision, v1 record and link evidence, and independent review. |
| Change the store's consumption mechanism or replace Blobs with transactional storage | Store contract and migration plan, evidence for the selected platform, and separate authorization for any provider action. Keep the documented hosted-concurrency question open. |
| Publish, deploy, change CI or branch policy, or run provider checks | Owner authorization and the applicable review and hosted verification. The current repository remains undeployed. |
