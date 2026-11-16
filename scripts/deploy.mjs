#!/usr/bin/env node
// The deploy path, scripted. Deploying is the owner's decision.
//
//   node scripts/deploy.mjs                    print the plan, deploy nothing
//   node scripts/deploy.mjs --draft --confirm  deploy a draft (preview URL)
//   node scripts/deploy.mjs --prod --confirm   deploy to production
//   add --json for machine-readable output
//
// Without --confirm this script only reports what it would do. With it, the
// script refuses to deploy unless the working tree is committed, reinstalls
// node_modules exactly from the lockfile (npm ci --ignore-scripts), runs the
// tests and security checks on that install, and only then calls the Netlify
// CLI. So what is bundled is what the lockfile says, not whatever was in
// node_modules before.
//
// It never logs in, creates a site or links one. Those are one-time steps the
// owner does by hand; docs/deploy.md lists them.

import { existsSync } from "node:fs";
import path from "node:path";

import { ROOT, finish, isOnPath, mark, run, runNpm, toolPath } from "./lib/cli.mjs";

const args = process.argv.slice(2);
const confirm = args.includes("--confirm");
const production = args.includes("--prod");
const draft = args.includes("--draft");
const netlify = toolPath("netlify", "NETLIFY_BIN");

const head = run("git", ["rev-parse", "--short", "HEAD"]);
const commit = head.status === 0 ? head.stdout.trim() : null;
const dirty = run("git", ["status", "--porcelain"]).stdout.trim() !== "";
// Looked up, not run: planning a deploy must not start the CLI.
const cliInstalled = process.env.NETLIFY_BIN ? existsSync(netlify) : isOnPath(netlify);
const deployArgs = ["deploy", ...(production ? ["--prod"] : []), "--message", `commit ${commit ?? "unknown"}`];

const preconditions = [
  { name: "exactly one of --draft or --prod", pass: production !== draft },
  { name: "at least one commit", pass: commit !== null },
  { name: "working tree committed", pass: !dirty },
  { name: "Netlify CLI installed", pass: cliInstalled },
  { name: "folder linked to a Netlify project (.netlify/state.json)", pass: existsSync(path.join(ROOT, ".netlify", "state.json")) },
];

const result = {
  mode: production ? "production" : draft ? "draft" : "not chosen",
  confirmed: confirm,
  commit,
  preconditions,
  plan: [
    "npm ci --ignore-scripts",
    "node demo.mjs",
    `netlify ${deployArgs.join(" ")}`,
    "node scripts/live-check.mjs <the URL the deploy prints> --previous <the permalink of the deploy before>",
  ],
  deployed: false,
  pass: true,
};

if (confirm) {
  const ready = preconditions.every((item) => item.pass);
  let checksPass = false;
  if (ready) {
    const installed = runNpm(["ci", "--ignore-scripts"], { stdio: "inherit" }).status === 0;
    preconditions.push({ name: "clean install from the lockfile", pass: installed });
    if (installed) {
      checksPass = run(process.execPath, ["demo.mjs"], { stdio: "inherit" }).status === 0;
      preconditions.push({ name: "tests and security checks pass", pass: checksPass });
    }
  }
  if (ready && checksPass) {
    // The CLI is a .cmd shim on Windows, so it is started through a shell.
    const deploy = run(`${netlify} ${deployArgs.map((arg) => (arg.includes(" ") ? `"${arg}"` : arg)).join(" ")}`, [], {
      shell: true,
      stdio: "inherit",
    });
    result.deployed = deploy.status === 0;
  }
  result.pass = result.deployed;
}

finish(result, (r) =>
  [
    r.confirmed ? `Deploy (${r.mode})` : "Deploy plan. Nothing was deployed. Add --draft or --prod with --confirm to deploy.",
    ...r.preconditions.map((item) => `  ${mark(item.pass)}  ${item.name}`),
    "Steps:",
    ...r.plan.map((step, index) => `  ${index + 1}. ${step}`),
    r.confirmed ? `Result: ${r.deployed ? "deployed" : "NOT deployed"}` : "Result: plan only",
  ].join("\n"),
);
