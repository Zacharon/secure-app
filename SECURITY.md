# Security policy

## Reporting a vulnerability

Report it privately through GitHub's private vulnerability reporting:

https://github.com/Zacharon/secure-app/security/advisories/new

Please do not open a public issue for a vulnerability. No email address is published for this project, on purpose.

The same route is published for the running site in `/.well-known/security.txt` (source: `public/.well-known/security.txt`).

Status of this route: the link above works only after the repository is public and private vulnerability reporting is switched on in its settings. Both are steps the owner has not taken yet. See "Owner steps" in the README.

## What to include

- What you did, as steps someone else can repeat.
- What you expected and what happened.
- Whether you used the deployed site or a local copy.

Do not send real secrets. Use made-up text.

## Scope

In scope:

- Reading a secret without having its link.
- Reading a secret more than once.
- Getting the server to store or return something other than one fixed-size ciphertext.
- Running script in another person's browser through this site.
- Anything that makes the server learn a key or a plaintext.

Out of scope, because the README already states them as limits:

- Whoever has the link can read the secret once.
- Whoever controls the hosting account can change the JavaScript the site serves.
- Nothing protects the device a secret is typed or read on.
- Volume-based denial of service against the free hosting tier.

## What to expect

This is a portfolio project maintained by one person, with no bounty. Reports are read and answered as time allows. A fix, if one is needed, is committed with a test that fails without it.

## Supported versions

Only the current `main` branch.
