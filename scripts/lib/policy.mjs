// The security policy, written once as functions that return a list of
// violations. An empty list means the input meets the policy.
//
// The same functions judge the committed config files (in the tests), the
// responses of the API handlers (in the tests) and the headers a deployed site
// really sends (scripts/live-check.mjs).

import { JSDOM } from "jsdom";

const ONE_YEAR_SECONDS = 31536000;

function get(headers, name) {
  const value = typeof headers.get === "function" ? headers.get(name) : headers[name];
  return value === undefined || value === null ? null : String(value);
}

export function parseCsp(value) {
  const directives = new Map();
  for (const part of value.split(";")) {
    const [name, ...sources] = part.trim().split(/\s+/);
    if (name) {
      directives.set(name.toLowerCase(), sources);
    }
  }
  return directives;
}

/**
 * @param headers a Headers object, a Map or a plain object of lower-case names
 * @param kind "static" for pages and assets, "api" for JSON responses
 */
export function checkHeaderPolicy(headers, kind) {
  const problems = [];
  const expectExact = (name, wanted) => {
    const value = get(headers, name);
    if (value === null) {
      problems.push(`${name} is missing`);
    } else if (value.toLowerCase() !== wanted.toLowerCase()) {
      problems.push(`${name} is "${value}", expected "${wanted}"`);
    }
  };

  const cspValue = get(headers, "content-security-policy");
  if (cspValue === null) {
    problems.push("content-security-policy is missing");
  } else {
    const csp = parseCsp(cspValue);
    const required = { "default-src": "'none'", "frame-ancestors": "'none'" };
    if (kind === "static") {
      Object.assign(required, {
        "script-src": "'self'",
        "style-src": "'self'",
        "connect-src": "'self'",
        "base-uri": "'none'",
        "form-action": "'none'",
      });
    }
    for (const [name, wanted] of Object.entries(required)) {
      const sources = csp.get(name);
      if (!sources) {
        problems.push(`CSP has no ${name}`);
      } else if (sources.join(" ") !== wanted) {
        problems.push(`CSP ${name} is "${sources.join(" ")}", expected "${wanted}"`);
      }
    }
    // Whatever else is listed, every source must be 'self' or 'none'. That
    // rules out inline script and style, eval, wildcards and other origins.
    for (const [name, sources] of csp) {
      for (const source of sources) {
        if (source !== "'self'" && source !== "'none'") {
          problems.push(`CSP ${name} allows ${source}`);
        }
      }
    }
  }

  const hsts = get(headers, "strict-transport-security");
  const maxAge = hsts === null ? null : /max-age=(\d+)/i.exec(hsts);
  if (hsts === null) {
    problems.push("strict-transport-security is missing");
  } else {
    if (!maxAge || Number(maxAge[1]) < ONE_YEAR_SECONDS) {
      problems.push("strict-transport-security max-age is under one year");
    }
    if (!/includeSubDomains/i.test(hsts)) {
      problems.push("strict-transport-security lacks includeSubDomains");
    }
  }

  expectExact("referrer-policy", "no-referrer");
  expectExact("x-content-type-options", "nosniff");
  expectExact("x-frame-options", "DENY");
  expectExact("cross-origin-resource-policy", "same-origin");

  const cacheControl = get(headers, "cache-control");
  if (cacheControl === null || !/\bno-store\b/i.test(cacheControl)) {
    problems.push("cache-control does not include no-store");
  }

  if (kind === "static") {
    expectExact("cross-origin-opener-policy", "same-origin");
    if (get(headers, "permissions-policy") === null) {
      problems.push("permissions-policy is missing");
    }
  } else {
    const contentType = get(headers, "content-type");
    if (contentType === null || !contentType.toLowerCase().startsWith("application/json")) {
      problems.push("content-type is not application/json");
    }
  }
  return problems;
}

/** A page may load script and style only from this site, never inline. */
export function checkHtml(html) {
  const problems = [];
  const { document } = new JSDOM(html).window;
  const isLocal = (url) => url.startsWith("/") && !url.startsWith("//");
  for (const script of document.querySelectorAll("script")) {
    const src = script.getAttribute("src");
    if (src === null) {
      problems.push("inline <script>");
    } else if (!isLocal(src)) {
      problems.push(`script from another origin: ${src}`);
    }
  }
  if (document.querySelector("style")) {
    problems.push("inline <style>");
  }
  for (const tag of ["base", "iframe", "object", "embed"]) {
    if (document.querySelector(tag)) {
      problems.push(`<${tag}> element`);
    }
  }
  for (const element of document.querySelectorAll("*")) {
    for (const attribute of element.attributes) {
      const name = attribute.name.toLowerCase();
      const value = attribute.value.trim();
      if (name.startsWith("on")) {
        problems.push(`inline event handler: ${name}`);
      } else if (name === "style") {
        problems.push("inline style attribute");
      } else if (["src", "href", "action", "formaction"].includes(name) && !isLocal(value)) {
        problems.push(`${name} leaves this site: ${value}`);
      }
    }
  }
  return problems;
}

/**
 * GitHub Actions workflow rules: read-only token by default, every action
 * pinned to a full commit SHA, and no trigger that runs fork code with
 * secrets. Line-based on purpose, so it needs no YAML library.
 */
export function checkWorkflow(text) {
  const problems = [];
  const lines = text.split(/\r?\n/).filter((line) => !line.trim().startsWith("#"));
  const topLevelPermissions = lines.findIndex((line) => /^permissions:\s*$/.test(line));
  if (topLevelPermissions === -1) {
    problems.push("no top-level permissions block");
  } else {
    const granted = [];
    for (const line of lines.slice(topLevelPermissions + 1)) {
      if (!/^\s+\S/.test(line)) {
        break;
      }
      granted.push(line.trim());
    }
    if (granted.join(",") !== "contents: read") {
      problems.push(`top-level permissions are "${granted.join(", ")}", expected "contents: read"`);
    }
  }
  for (const line of lines) {
    const uses = /^\s*(?:-\s*)?uses:\s*(\S+)/.exec(line);
    if (uses && !uses[1].startsWith("./") && !/^[\w.-]+\/[\w./-]+@[0-9a-f]{40}$/.test(uses[1])) {
      problems.push(`action not pinned to a commit SHA: ${uses[1]}`);
    }
    if (/pull_request_target/.test(line)) {
      problems.push("uses the pull_request_target trigger");
    }
  }
  return problems;
}

/** Rules for the `config` export of an API function. */
export function checkApiFunctionConfig(config) {
  const problems = [];
  if (typeof config?.path !== "string" || !config.path.startsWith("/api/")) {
    problems.push("path is not a single /api/ path");
  }
  if (config?.method !== "POST") {
    problems.push("method is not limited to POST");
  }
  const limit = config?.rateLimit;
  if (!limit) {
    problems.push("no rateLimit");
  } else {
    if (!(Number.isInteger(limit.windowLimit) && limit.windowLimit > 0 && limit.windowLimit <= 60)) {
      problems.push("rateLimit.windowLimit is not between 1 and 60");
    }
    if (!(Number.isInteger(limit.windowSize) && limit.windowSize > 0 && limit.windowSize <= 180)) {
      problems.push("rateLimit.windowSize is not between 1 and 180 seconds");
    }
    if (!Array.isArray(limit.aggregateBy) || !limit.aggregateBy.includes("ip")) {
      problems.push("rateLimit is not per IP");
    }
    if (limit.action !== undefined && limit.action !== "rate_limit") {
      problems.push("rateLimit does not block");
    }
  }
  return problems;
}

// The fields RFC 9116 defines. Anything else in security.txt is refused, so
// the file cannot be used to point at an origin nobody approved.
const SECURITY_TXT_FIELDS = new Set([
  "acknowledgments",
  "canonical",
  "contact",
  "csaf",
  "encryption",
  "expires",
  "hiring",
  "policy",
  "preferred-languages",
]);
// Fields whose value must be an https URL.
const SECURITY_TXT_URL_FIELDS = new Set(["acknowledgments", "canonical", "contact", "csaf", "encryption", "hiring", "policy"]);

/**
 * RFC 9116 field rules, plus this project's rules: no email address, every
 * URL in an approved field and over https, Canonical (if present) naming a
 * security.txt path, and no URL in a comment.
 */
export function checkSecurityTxt(text, nowMs) {
  const problems = [];
  const lines = text.split(/\r?\n/).filter((line) => line.trim() !== "");
  for (const comment of lines.filter((line) => line.startsWith("#"))) {
    if (/https?:\/\//i.test(comment)) {
      problems.push("a comment contains a URL");
    }
  }
  const fields = lines
    .filter((line) => !line.startsWith("#"))
    .map((line) => [line.slice(0, line.indexOf(":")).trim().toLowerCase(), line.slice(line.indexOf(":") + 1).trim()]);
  for (const [name, value] of fields) {
    if (!SECURITY_TXT_FIELDS.has(name)) {
      problems.push(`unknown field: ${name}`);
    } else if (SECURITY_TXT_URL_FIELDS.has(name) && !/^https:\/\/[^\s/]+\.[^\s/]+\/\S*$/.test(value)) {
      problems.push(`${name[0].toUpperCase()}${name.slice(1)} is not an https URL: ${value}`);
    }
  }
  if (!fields.some(([name]) => name === "contact")) {
    problems.push("no Contact field");
  }
  for (const [, value] of fields.filter(([name]) => name === "canonical")) {
    if (!value.endsWith("/.well-known/security.txt")) {
      problems.push(`Canonical does not name a security.txt: ${value}`);
    }
  }
  if (/mailto:|[\w.+-]+@[\w-]+\.[\w.]+/.test(text)) {
    problems.push("contains an email address");
  }
  const expires = fields.filter(([name]) => name === "expires").map(([, value]) => Date.parse(value));
  if (expires.length !== 1 || Number.isNaN(expires[0])) {
    problems.push("needs exactly one valid Expires field");
  } else if (expires[0] <= nowMs) {
    problems.push("Expires is in the past");
  }
  return problems;
}

/**
 * A file the site serves may name no other origin. Two exceptions, each
 * checked by its own rule rather than by counting: the SVG namespace in an
 * SVG file, and the approved fields of security.txt (checkSecurityTxt).
 */
export function checkServedOrigins(file, text) {
  if (file === ".well-known/security.txt") {
    return [];
  }
  const urls = text.match(/https?:\/\/[^\s"'<>)]+/g) ?? [];
  const allowed = file.endsWith(".svg") ? ["http://www.w3.org/2000/svg"] : [];
  return urls.filter((url) => !allowed.includes(url)).map((url) => `${file}: names another origin: ${url}`);
}

/**
 * The README's deployment and CI status, from explicit markers:
 *   <!-- deployment-status: not-deployed -->
 *   <!-- deployment-status: deployed https://example.netlify.app -->
 *   <!-- ci-status: not-run -->   or   <!-- ci-status: run -->
 * The rest of the README must agree with them, so the owner's post-deploy
 * edit (change the marker, put the URL in) passes and a half-done one fails.
 */
export function checkReadmeStatus(readme) {
  const problems = [];
  const deploy = /<!-- deployment-status: (not-deployed|deployed (https:\/\/\S+)) -->/.exec(readme);
  const deployedUrls = readme.match(/https?:\/\/[\w.-]+\.netlify\.app\S*/gi) ?? [];
  if (!deploy) {
    problems.push("no deployment-status marker");
  } else if (deploy[1] === "not-deployed") {
    if (!/Not deployed yet/.test(readme)) {
      problems.push('marker says not-deployed but the README does not say "Not deployed yet"');
    }
    if (deployedUrls.length > 0) {
      problems.push("marker says not-deployed but the README names a deployed URL");
    }
  } else {
    if (/Not deployed yet/.test(readme)) {
      problems.push('marker says deployed but the README still says "Not deployed yet"');
    }
    if (readme.split(deploy[2]).length < 3) {
      problems.push("the deployed URL in the marker does not appear in the README text");
    }
  }
  const ci = /<!-- ci-status: (not-run|run) -->/.exec(readme);
  if (!ci) {
    problems.push("no ci-status marker");
  } else if (ci[1] === "not-run" && !/not yet run on GitHub/.test(readme)) {
    problems.push('marker says CI has not run but the README does not say "not yet run on GitHub"');
  } else if (ci[1] === "run" && /not yet run on GitHub/.test(readme)) {
    problems.push('marker says CI has run but the README still says "not yet run on GitHub"');
  }
  if (/badge|shields\.io/i.test(readme)) {
    problems.push("the README shows a badge");
  }
  return problems;
}

// GitHub Actions reports its checks under this app id.
const GITHUB_ACTIONS_APP_ID = 15368;

/** The check names a workflow's jobs report: each job's `name:`, or its id. */
export function workflowCheckNames(text) {
  const lines = text.split(/\r?\n/);
  const start = lines.findIndex((line) => /^jobs:\s*$/.test(line));
  const names = [];
  for (const line of start === -1 ? [] : lines.slice(start + 1)) {
    if (/^\S/.test(line)) {
      break;
    }
    const job = /^ {2}([\w-]+):\s*$/.exec(line);
    const name = /^ {4}name:\s*["']?(.+?)["']?\s*$/.exec(line);
    if (job) {
      names.push(job[1]);
    } else if (name && names.length > 0) {
      names[names.length - 1] = name[1];
    }
  }
  return names;
}

/**
 * A branch ruleset that makes the CI gate binding: active on the default
 * branch, no bypass, no deletion or force push, changes through a pull
 * request, and every job of the workflows required to pass, by the exact
 * name GitHub Actions reports.
 */
export function checkRuleset(ruleset, workflowTexts) {
  const problems = [];
  if (ruleset?.enforcement !== "active") {
    problems.push("enforcement is not active");
  }
  if (ruleset?.target !== "branch" || !ruleset?.conditions?.ref_name?.include?.includes("~DEFAULT_BRANCH")) {
    problems.push("does not target the default branch");
  }
  if ((ruleset?.bypass_actors ?? []).length > 0) {
    problems.push("has bypass actors");
  }
  const rules = new Map((ruleset?.rules ?? []).map((rule) => [rule.type, rule]));
  for (const type of ["deletion", "non_fast_forward", "pull_request", "required_status_checks"]) {
    if (!rules.has(type)) {
      problems.push(`no ${type} rule`);
    }
  }
  const checks = rules.get("required_status_checks")?.parameters;
  if (checks) {
    if (checks.strict_required_status_checks_policy !== true) {
      problems.push("required checks are not strict (branch must be up to date)");
    }
    const required = checks.required_status_checks ?? [];
    if (required.some((check) => check.integration_id !== GITHUB_ACTIONS_APP_ID)) {
      problems.push("a required check is not tied to GitHub Actions");
    }
    const wanted = workflowTexts.flatMap(workflowCheckNames).sort();
    const named = required.map((check) => check.context).sort();
    for (const name of named.filter((context) => !wanted.includes(context))) {
      problems.push(`requires a check no workflow job reports: ${name}`);
    }
    for (const name of wanted.filter((job) => !named.includes(job))) {
      problems.push(`does not require the workflow job: ${name}`);
    }
  }
  return problems;
}
