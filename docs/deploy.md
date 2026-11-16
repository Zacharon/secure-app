# Deploying

**Not deployed yet.** Nothing on this page has been run. The commands come from Netlify's documentation as checked on 2026-11-16. Deploying is the owner's decision, and the first deploy is also the first real test of several claims: see "Not verified" in the README.

## What gets deployed

| Part | Source | Becomes |
|---|---|---|
| Static site | `public/` | Pages, scripts and styles on Netlify's CDN, with the headers in `public/_headers` |
| Functions | `netlify/functions/*.mjs` | `POST /api/secrets`, `POST /api/secrets/reveal`, and an hourly sweep |
| Store | created on first write | A site-wide Netlify Blobs store called `secrets` |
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

`scripts/deploy.mjs` refuses to deploy unless the working tree is committed, the folder is linked, and `node demo.mjs` passes. It then runs `netlify deploy`, with `--prod` for production. It does not log in, create or link anything.

The same thing without the script:

```sh
node demo.mjs
netlify deploy --prod --message "commit <short sha>"
```

Note: the hourly sweep is a scheduled function. Netlify runs those only on the published production deploy, not on drafts.

## After the first production deploy

1. Run `node scripts/live-check.mjs <url> --probe-rate-limit` and keep the output. It is the evidence for headers as served, the HTTPS redirect, the simultaneous-reader result on the hosted store, and the rate limit.
2. Open the site in a browser, create a secret, open the link in a private window, and reveal it. Check the browser console for Content-Security-Policy errors: there should be none.
3. Replace "Not deployed yet" in the README with the URL, and move each item that the live check confirmed out of "Not verified".
4. Add a `Canonical:` line with the site's `security.txt` URL to `public/.well-known/security.txt`.
5. In the GitHub repository settings, switch on private vulnerability reporting, so the contact link in `security.txt` works.
6. Try the kill switch once: `netlify blobs:set secrets meta/intake closed`, confirm the create form reports that intake is closed, then `netlify blobs:delete secrets meta/intake`.

## Alternative: deploy from GitHub

Once the repository is public, the project can be connected to it in the Netlify UI so that every push to `main` builds and deploys. `netlify.toml` already carries the settings that needs. This trades the owner's explicit deploy step for convenience, and it makes the GitHub account part of the trust root as well.

## Rolling back

Netlify keeps earlier deploys. Publishing an earlier one from the Deploys page restores the previous static files and functions. Stored secrets are unaffected, because they live in the site-wide store, not in a deploy.
