#!/usr/bin/env node
// Checks a running copy of the app from the outside, over HTTP.
//
//   node scripts/live-check.mjs <base-url> [--json] [--readers 8] [--probe-rate-limit]
//                               [--previous <permalink of an earlier deploy>]
//
// This is the script that turns the README's "Not verified" list into
// evidence once the site is deployed: headers as really served, the HTTPS
// redirect, and whether the hosted store lets exactly one of several
// simultaneous readers win.
//
// It stores a few synthetic secrets and reads them back. Each is 4 KB of
// ciphertext with a one hour lifetime. With --probe-rate-limit it also sends
// a burst of reveal requests for an id that does not exist, to see whether
// the platform starts answering 429.
//
// With --previous it asks an earlier deploy's permalink whether its API still
// answers. Netlify keeps every deploy reachable at its own address, and an
// earlier production deploy uses the production store with its old code. A
// "yes" means that deploy should be deleted or locked (docs/operations.md).
//
// The test suite runs it against the local stand-in server. It has not been
// run against Netlify.

import path from "node:path";
import { fileURLToPath } from "node:url";

import { decryptSecret, encryptSecret, redemptionProof, toBase64Url } from "../public/js/crypto.js";
import { LIMITS } from "../public/js/limits.js";
import { finish, mark } from "./lib/cli.mjs";
import { ERRORS } from "../src/server/http.js";
import { checkHeaderPolicy } from "./lib/policy.mjs";

const PLAINTEXT = "live-check synthetic secret, safe to delete";

function post(base, pathname, body) {
  return fetch(new URL(pathname, base), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: typeof body === "string" ? body : JSON.stringify(body),
    redirect: "manual",
  });
}

async function createSecret(base) {
  const { ciphertext, iv, key } = await encryptSecret(PLAINTEXT);
  const { verifier, verifierHash } = await redemptionProof(key);
  const response = await post(base, "/api/secrets", { v: LIMITS.version, ciphertext, iv, ttl: LIMITS.ttlSeconds[0], verifierHash });
  const data = response.status === 201 ? await response.json() : null;
  return { response, id: data?.id, key, verifier };
}

/** A well-formed verifier that matches nothing. */
const strayVerifier = () => toBase64Url(crypto.getRandomValues(new Uint8Array(LIMITS.verifierBytes)));

/** A well-formed id that was never issued. */
function unknownId() {
  const expiry = Math.floor(Date.now() / 1000) + LIMITS.ttlSeconds[0];
  return `${expiry.toString(36)}.${toBase64Url(crypto.getRandomValues(new Uint8Array(LIMITS.idRandomBytes)))}`;
}

export async function runLiveCheck(baseUrl, { readers = 8, probeRateLimit = false, previousUrl = null } = {}) {
  const base = new URL(baseUrl);
  const checks = [];
  const add = (name, pass, detail, skipped = false) => checks.push({ name, pass, skipped, detail });
  const step = async (name, action) => {
    try {
      await action();
    } catch (error) {
      add(name, false, `could not run: ${error?.message ?? error}`);
    }
  };

  await step("static headers as served", async () => {
    const problems = [];
    for (const pathname of ["/", "/s/", "/js/main-create.js", "/css/app.css", "/.well-known/security.txt"]) {
      const response = await fetch(new URL(pathname, base), { redirect: "manual" });
      if (response.status !== 200) {
        problems.push(`${pathname}: status ${response.status}`);
      }
      problems.push(...checkHeaderPolicy(response.headers, "static").map((problem) => `${pathname}: ${problem}`));
      await response.arrayBuffer();
    }
    add("static headers as served", problems.length === 0, problems.length === 0 ? "5 paths returned 200 with the full header set" : problems.join("; "));
  });

  await step("http redirects to https", async () => {
    if (base.protocol !== "https:") {
      add("http redirects to https", true, "skipped: the target is not https", true);
      return;
    }
    const response = await fetch(`http://${base.host}/`, { redirect: "manual" });
    const location = response.headers.get("location") ?? "";
    const pass = [301, 308].includes(response.status) && location.startsWith("https://");
    add("http redirects to https", pass, `http returned ${response.status} with location "${location}"`);
  });

  let secret = null;
  await step("create", async () => {
    secret = await createSecret(base);
    const problems = checkHeaderPolicy(secret.response.headers, "api");
    const pass = secret.response.status === 201 && problems.length === 0;
    add("create", pass, `status ${secret.response.status}${problems.length ? `; ${problems.join("; ")}` : ", API headers complete"}`);
  });

  await step("simultaneous readers", async () => {
    if (!secret?.id) {
      add("simultaneous readers", false, "no secret was created");
      return;
    }
    const responses = await Promise.all(Array.from({ length: readers }, () => post(base, "/api/secrets/reveal", { id: secret.id, verifier: secret.verifier })));
    const winners = responses.filter((response) => response.status === 200);
    const others = responses.filter((response) => response.status !== 200).map((response) => response.status);
    const cleanLosers = others.every((status) => status === 404);
    let decrypted = false;
    if (winners.length > 0) {
      decrypted = (await decryptSecret(await winners[0].json(), secret.key)) === PLAINTEXT;
    }
    add(
      "simultaneous readers",
      winners.length === 1 && cleanLosers && decrypted,
      `${readers} reads started together: ${winners.length} got the ciphertext, the rest returned ${[...new Set(others)].join(", ") || "nothing"}; the winner ${decrypted ? "decrypted correctly" : "did not decrypt"}`,
    );
    const again = await post(base, "/api/secrets/reveal", { id: secret.id, verifier: secret.verifier });
    add("second read fails", again.status === 404, `a later read of the same id returned ${again.status}`);
  });

  await step("GET does not consume", async () => {
    const fresh = await createSecret(base);
    const get = await fetch(new URL("/api/secrets/reveal", base), { redirect: "manual" });
    const body = await get.text();
    const afterGet = await post(base, "/api/secrets/reveal", { id: fresh.id, verifier: fresh.verifier });
    add(
      "GET does not consume",
      get.status !== 200 && !body.includes("ciphertext") && afterGet.status === 200,
      `GET on the reveal endpoint returned ${get.status}; the secret was then still readable by POST (${afterGet.status})`,
    );
  });

  await step("bad input is refused", async () => {
    const oversized = await post(base, "/api/secrets", "x".repeat(LIMITS.maxCreateBodyBytes + 1));
    const malformedId = await post(base, "/api/secrets/reveal", { id: "1", verifier: strayVerifier() });
    const unknown = await post(base, "/api/secrets/reveal", { id: unknownId(), verifier: strayVerifier() });
    const target = await createSecret(base);
    const idOnly = await post(base, "/api/secrets/reveal", { id: target.id });
    const wrongVerifier = await post(base, "/api/secrets/reveal", { id: target.id, verifier: strayVerifier() });
    const stillThere = await post(base, "/api/secrets/reveal", { id: target.id, verifier: target.verifier });
    add(
      "the id alone cannot burn a secret",
      idOnly.status === 400 && wrongVerifier.status === 404 && stillThere.status === 200,
      `id only ${idOnly.status}, wrong verifier ${wrongVerifier.status}, then the right verifier ${stillThere.status}`,
    );
    const pass = oversized.status === 413 && malformedId.status === 400 && unknown.status === 404;
    add("bad input is refused", pass, `oversized body ${oversized.status}, malformed id ${malformedId.status}, unknown id ${unknown.status}`);
  });

  await step("rate limit", async () => {
    if (!probeRateLimit) {
      add("rate limit", true, "skipped: pass --probe-rate-limit to send a burst", true);
      return;
    }
    // Netlify says blocking can lag the threshold by up to 10 seconds.
    const deadline = Date.now() + 25000;
    let sent = 0;
    let limited = false;
    while (!limited && Date.now() < deadline) {
      const burst = await Promise.all(Array.from({ length: 20 }, () => post(base, "/api/secrets/reveal", { id: unknownId(), verifier: strayVerifier() })));
      sent += burst.length;
      limited = burst.some((response) => response.status === 429);
    }
    add("rate limit", limited, limited ? `a 429 arrived after ${sent} requests` : `no 429 after ${sent} requests in 25 seconds`);
  });

  await step("previous deploy", async () => {
    if (!previousUrl) {
      add("previous deploy", true, "skipped: pass --previous <permalink> to probe an earlier deploy", true);
      return;
    }
    const answer = await post(new URL(previousUrl), "/api/secrets/reveal", { id: unknownId(), verifier: strayVerifier() });
    const { verdict, reason } = classifyPreviousDeploy(answer.status, await answer.text());
    const detail =
      verdict === "live"
        ? `the earlier deploy's API still answers (status ${answer.status}). Delete or lock that deploy: docs/operations.md`
        : `cannot tell (status ${answer.status}): ${reason}`;
    // "Gone" is never reported: see classifyPreviousDeploy. UNKNOWN is not a pass.
    checks.push({ name: "previous deploy", pass: false, skipped: false, state: verdict, detail });
  });

  return { target: base.origin, pass: checks.every((check) => check.pass), checks };
}

/**
 * What an earlier deploy's answer to a reveal request means.
 *
 *   "live"     its function answered: the body parses (JSON.parse) as this
 *              API's JSON, either an error code from src/server/http.js with
 *              the status that code always has, or a 200 carrying a ciphertext
 *   "unknown"  everything else, with a reason
 *
 * There is no "gone". Proving a deploy was deleted needs a positive sign of
 * the platform's own not-found answer for a deleted deploy, such as a
 * specific header or content type, and none has been observed because
 * nothing has been deployed. A non-JSON 404 is what a deleted deploy is
 * expected to return, but a truncated body, a proxy or another site could
 * return one too, so it stays UNKNOWN until the real answer has been seen
 * and this function updated to recognise it (docs/deploy.md).
 *
 * @returns {{verdict: "live" | "unknown", reason: string}}
 */
export function classifyPreviousDeploy(status, bodyText) {
  const unknown = (reason) => ({ verdict: "unknown", reason });
  if (status === 429) {
    return unknown("rate limited; try again later");
  }
  if (status >= 500) {
    return unknown("a server error says nothing about the function; try again later");
  }
  let body;
  try {
    body = JSON.parse(bodyText);
  } catch {
    return status === 404
      ? unknown("a 404 that is not this API's JSON. A deleted deploy is expected to answer like this, but that has not been observed, so it is not proof. Check the permalink by hand (docs/deploy.md)")
      : unknown("the body is not JSON and not a recognised answer");
  }
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    return unknown("JSON that is not this API's response shape");
  }
  if (typeof body.error === "string" && Object.hasOwn(ERRORS, body.error) && ERRORS[body.error] === status) {
    return { verdict: "live", reason: `the API's own "${body.error}" error` };
  }
  if (status === 200 && typeof body.ciphertext === "string") {
    return { verdict: "live", reason: "the API returned a ciphertext" };
  }
  return unknown("JSON that is not this API's response shape");
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const target = args.find((arg) => /^https?:\/\//.test(arg));
  if (!target) {
    console.error("Usage: node scripts/live-check.mjs <base-url> [--json] [--readers 8] [--probe-rate-limit] [--previous <permalink>]");
    process.exit(2);
  }
  const readers = args.includes("--readers") ? Number(args[args.indexOf("--readers") + 1]) : 8;
  const previousUrl = args.includes("--previous") ? args[args.indexOf("--previous") + 1] : null;
  const result = await runLiveCheck(target, { readers, previousUrl, probeRateLimit: args.includes("--probe-rate-limit") });
  finish(result, (r) =>
    [
      `Live check of ${r.target}`,
      ...r.checks.map((check) => `  ${check.skipped ? "SKIP" : check.state === "unknown" ? "UNKNOWN" : mark(check.pass)}  ${check.name}: ${check.detail}`),
      `Result: ${r.pass ? "PASS" : "FAIL"}`,
    ].join("\n"),
  );
}
