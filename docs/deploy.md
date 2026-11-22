# Deploying

**Not deployed.** Nothing on this page has been run. The commands come from Netlify's documentation as checked on 2026-11-16. Deploying is the owner's decision, and the first deploy is also the first real test of several claims: see "Not verified" in the README.

## What gets deployed

| Part | Source | Becomes |
|---|---|---|
| Static site | `public/` | Pages, scripts and styles on Netlify's CDN, with the headers in `public/_headers` |
| Functions | `netlify/functions/*.mjs` | `POST /api/secrets`, `POST /api/secrets/reveal`, and an hourly sweep |
| Stores | created on first write | Two site-wide Netlify Blobs stores: `secrets` for the production deploy context only, and `secrets-nonproduction` for drafts, branch deploys and previews. Each function chooses from the deploy context Netlify passes it (`storeNameForContext` in `src/server/store.js`). Not verified until deployed |
| Build settings | `netlify.toml` | Publish folder, functions folder, and `node demo.mjs` as the build command |

Because the build command is `node demo.mjs`, a deploy fails if a test or a security check fails. Netlify installs dependencies from the committed `package-lock.json` and takes the Node version from `.nvmrc`.

No environment variable or secret has to be set. The project has none.

## One-time setup, by the owner

1. A Netlify account, with two-factor authentication switched on. The account is the trust root for the served JavaScript (threat T06 in [threat-model.md](threat-model.md)).
2. The Netlify CLI on PATH. Install it however you prefer, for example `npm install --global netlify-cli`.
3. `netlify login`
4. In this folder: `netlify init` to create a project and link the folder to it. Choose manual deploys unless the GitHub repository is already published.

Step 4 writes `.netlify/state.json`, which is git-ignored.

## Each deploy

Plan only, deploys nothing:

```sh
node scripts/deploy.mjs
```

A draft deploy on a preview URL, then the outside-in check against it:

```sh
node scripts/deploy.mjs --draft --confirm
node scripts/live-check.mjs <draft URL printed by the deploy>
```

Production:

```sh
node scripts/deploy.mjs --prod --confirm
node scripts/live-check.mjs <production URL> --probe-rate-limit
```

`scripts/deploy.mjs` refuses to deploy unless the working tree is committed and the folder is linked. It then reinstalls `node_modules` exactly from the lockfile with `npm ci --ignore-scripts`, runs `node demo.mjs` on that install, and only then runs `netlify deploy`, with `--prod` for production. So the functions are bundled from what the lockfile says, not from whatever `node_modules` held. It does not log in, create or link anything.

The same thing without the script:

```sh
npm ci --ignore-scripts
node demo.mjs
netlify deploy --prod --message "commit <short sha>"
```

Note: the hourly sweep is a scheduled function. Netlify runs those only on the published production deploy, not on drafts, and that sweep opens only the production store. Secrets and claim markers that drafts write to `secrets-nonproduction` are refused once expired but are never swept: list them with `netlify blobs:list secrets-nonproduction` and delete them by hand after testing.

Note: every deploy stays reachable at its own permalink, and an earlier production deploy keeps running its own functions against the production store. After each production deploy, delete the earlier ones you do not need, and always the ones a security fix replaced. `live-check --previous <permalink>` reports whether an earlier deploy's API still answers. It can say "still answers" (FAIL) or UNKNOWN, and never "gone": proving a deploy was deleted needs a positive sign of Netlify's own answer for a deleted deploy, such as a specific header or content type, and none has been observed because nothing has been deployed. A plain 404 is the expected answer, but a truncated body or another server could give one too. After deleting a deploy, open its permalink by hand and confirm Netlify's not-found page. Once that answer has been seen, `classifyPreviousDeploy` in `scripts/live-check.mjs` can be taught to recognise it. See "If a vulnerability is reported" in [operations.md](operations.md).

## After the first production deploy

1. Run `node scripts/live-check.mjs <url> --probe-rate-limit` and keep the output. It is the evidence for headers as served, the HTTPS redirect, the simultaneous-reader result on the hosted store, the id-alone check, and the rate limit. Run it once more against the deploy's permalink with `--probe-rate-limit` to see whether the permalink domain has its own budget.
2. Open the site in a browser, create a secret, open the link in a private window, and reveal it. Check the browser console for Content-Security-Policy errors: there should be none.
3. In the README, change the marker `<!-- deployment-status: not-deployed -->` to `<!-- deployment-status: deployed <url> -->`, put the URL in the Live URL row in place of the "not deployed" text, and move each item that the live check confirmed out of "Not verified". The hygiene test checks that the marker and the text agree, so a half-done edit fails.
4. Add a `Canonical:` line with the site's `security.txt` URL to `public/.well-known/security.txt`. The checks accept it: they validate the fields, not a count of URLs.
5. In the GitHub repository settings, switch on private vulnerability reporting, so the contact link in `security.txt` works. Apply the branch ruleset, which is not applied yet: `gh api --method POST repos/Zacharon/secure-app/rulesets --input .github/rulesets/main.json`.
6. Try the kill switch once: `netlify blobs:set secrets meta/closed yes`, confirm the create form reports that intake is closed, then `netlify blobs:delete secrets meta/closed`.
7. Draft a deploy, create a secret on its URL, and confirm with `netlify blobs:list secrets` that it did not land in the production store.

## Alternative: deploy from GitHub

Once the repository is public, the project can be connected to it in the Netlify UI so that every push to `main` builds and deploys. `netlify.toml` already carries the settings that needs. This trades the owner's explicit deploy step for convenience, and it makes the GitHub account part of the trust root as well.

If you do this, **keep Deploy Previews switched off.** A Deploy Preview builds and runs the code of a pull request, from anyone who can open one, on Netlify. The store choice by deploy context is made by this repository's own functions, so it only holds while a deploy runs this code. A preview runs the pull request's code, which can open any store on the site, the production one included, because Netlify shares a site's stores across all of its deploys. Turning previews off is the control; the store choice is not. A preview also runs that code under this site's name and budget. Not verified until deployed.

## Rolling back

Netlify keeps earlier deploys. Publishing an earlier one from the Deploys page restores the previous static files and functions. Stored secrets are unaffected, because they live in the site-wide store, not in a deploy. Rolling back to a deploy from before a security fix brings the flaw back; delete such deploys instead of keeping them for rollback.
