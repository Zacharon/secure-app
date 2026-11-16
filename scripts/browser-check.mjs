#!/usr/bin/env node
// Drives the app in a real Chromium browser (Edge or Chrome, headless).
//
//   node scripts/browser-check.mjs [--json]
//
// The jsdom tests cannot show three things, and this can:
//   - the pages' module scripts load and run under the real Content-Security-
//     Policy header
//   - the browser enforces that policy (an injected inline script and a
//     request to another origin are both blocked)
//   - the key in the link fragment is in no request the browser makes
//
// It starts the local stand-in server on a free port and a private headless
// browser profile under .tmp/, runs the flow, and stops both. It is not part
// of `node demo.mjs` or CI, because it needs a browser installed. The browser
// is found on PATH, or set BROWSER_BIN to its full path.
//
// The server is the local stand-in, not Netlify, so this says nothing about
// headers as Netlify serves them.

import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import path from "node:path";

import { ROOT, finish, isOnPath, mark, wantsJson } from "./lib/cli.mjs";
import { startLocalServer } from "./local-server.mjs";

const SECOND = "second secret, synthetic";
const PAYLOAD = '<script>window.__secretRan = "yes";</script><img src="x" onerror="window.__secretRan = \'yes\'"><b>bold</b>';

function findBrowser() {
  if (process.env.BROWSER_BIN) {
    return process.env.BROWSER_BIN;
  }
  const names = ["google-chrome", "chromium", "chromium-browser", "microsoft-edge", "msedge", "chrome"];
  const onPath = names.find((name) => isOnPath(name));
  if (onPath) {
    return onPath;
  }
  // Standard install folders on Windows, built from the system's own variables.
  const suffixes = [["Microsoft", "Edge", "Application", "msedge.exe"], ["Google", "Chrome", "Application", "chrome.exe"]];
  for (const base of [process.env["ProgramFiles(x86)"], process.env.ProgramFiles, process.env.LOCALAPPDATA]) {
    for (const suffix of suffixes) {
      const candidate = base ? path.join(base, ...suffix) : null;
      if (candidate && existsSync(candidate)) {
        return candidate;
      }
    }
  }
  return null;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** A minimal Chrome DevTools Protocol client over the browser's websocket. */
class Devtools {
  constructor(socket) {
    this.socket = socket;
    this.nextId = 1;
    this.pending = new Map();
    this.events = [];
    socket.addEventListener("message", (message) => {
      const data = JSON.parse(message.data);
      if (data.id && this.pending.has(data.id)) {
        const { resolve, reject } = this.pending.get(data.id);
        this.pending.delete(data.id);
        if (data.error) {
          reject(new Error(data.error.message));
        } else {
          resolve(data.result);
        }
      } else if (data.method) {
        this.events.push(data);
      }
    });
  }

  static async connect(url) {
    const socket = new WebSocket(url);
    await new Promise((resolve, reject) => {
      socket.addEventListener("open", resolve, { once: true });
      socket.addEventListener("error", () => reject(new Error("could not connect to the browser")), { once: true });
    });
    return new Devtools(socket);
  }

  send(method, params = {}, sessionId = this.sessionId) {
    const id = this.nextId;
    this.nextId += 1;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.socket.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
    });
  }

  async evaluate(expression) {
    const { result, exceptionDetails } = await this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (exceptionDetails) {
      throw new Error(`page script failed: ${exceptionDetails.exception?.description ?? exceptionDetails.text}`);
    }
    return result.value;
  }

  async waitFor(expression, description) {
    for (let attempt = 0; attempt < 150; attempt += 1) {
      if (await this.evaluate(expression).catch(() => false)) {
        return;
      }
      await sleep(100);
    }
    throw new Error(`timed out waiting for ${description}`);
  }

  async open(url) {
    await this.send("Page.navigate", { url });
    await this.waitFor("document.readyState === 'complete'", `${url} to load`);
  }
}

async function runBrowserCheck() {
  const checks = [];
  const add = (name, pass, detail) => checks.push({ name, pass, detail });
  const browserPath = findBrowser();
  if (browserPath === null) {
    return { pass: false, browser: null, checks: [{ name: "browser found", pass: false, detail: "No Chromium browser on PATH. Set BROWSER_BIN to the full path of Chrome, Chromium or Edge." }] };
  }

  await mkdir(path.join(ROOT, ".tmp"), { recursive: true });
  const profile = await mkdtemp(path.join(ROOT, ".tmp", "browser-"));
  // Everything the server receives, as it arrived on the wire.
  const received = [];
  const server = await startLocalServer({ mode: "emulator", onRequest: (request) => received.push(JSON.stringify(request)) });
  const browser = spawn(
    browserPath,
    ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-gpu", "about:blank"],
    { stdio: "ignore" },
  );
  let devtools;
  let version = "unknown";
  try {
    // The browser writes the port it chose into its profile folder.
    const portFile = path.join(profile, "DevToolsActivePort");
    for (let attempt = 0; attempt < 150 && !existsSync(portFile); attempt += 1) {
      await sleep(100);
    }
    const [port, browserPathOnSocket] = (await readFile(portFile, "utf8")).trim().split("\n");
    devtools = await Devtools.connect(`ws://127.0.0.1:${port}${browserPathOnSocket}`);
    version = (await devtools.send("Browser.getVersion")).product;
    const { targetId } = await devtools.send("Target.createTarget", { url: "about:blank" });
    devtools.sessionId = (await devtools.send("Target.attachToTarget", { targetId, flatten: true })).sessionId;
    for (const domain of ["Page", "Runtime", "Network", "Log"]) {
      await devtools.send(`${domain}.enable`);
    }
    const problems = () =>
      devtools.events
        .filter((event) => event.method === "Runtime.exceptionThrown" || (event.method === "Log.entryAdded" && event.params.entry.level === "error"))
        .map((event) => event.params.entry?.text ?? event.params.exceptionDetails?.text ?? "exception");

    // 1. Create page: the module script must have run.
    await devtools.open(`${server.url}/`);
    await devtools.waitFor("!document.getElementById('create-button').disabled", "the create page script");
    const counter = await devtools.evaluate("document.getElementById('byte-counter').textContent");
    add("module script runs under the CSP", /^0 \/ \d+ bytes$/.test(counter), `the byte counter, which only the page script fills in, reads "${counter}"`);

    // 2. Create a secret made of markup.
    await devtools.evaluate(`(() => {
      const input = document.getElementById('secret-input');
      input.value = ${JSON.stringify(PAYLOAD)};
      input.dispatchEvent(new Event('input', { bubbles: true }));
      document.getElementById('create-button').click();
    })()`);
    await devtools.waitFor("!document.getElementById('result').hidden || document.getElementById('create-status').textContent !== ''", "the link");
    const link = await devtools.evaluate("document.getElementById('link-output').value");
    const fragment = link.includes("#") ? link.slice(link.indexOf("#") + 1) : "";
    const key = fragment.split(".").at(-1) ?? "";
    add("create returns a link", link.startsWith(`${server.url}/s/#`) && key.length > 0, link ? "the page showed a link on this origin with a fragment" : "no link was shown");

    // A second secret, for the pasted-link step further down.
    await devtools.evaluate(`(() => {
      document.getElementById('again-button').click();
      document.getElementById('secret-input').value = ${JSON.stringify(SECOND)};
      document.getElementById('create-button').click();
    })()`);
    await devtools.waitFor("!document.getElementById('result').hidden && document.getElementById('link-output').value !== ''", "the second link");
    const secondLink = await devtools.evaluate("document.getElementById('link-output').value");

    // 3. Open the link. Nothing may be requested from the API until the click.
    const apiCalls = () => devtools.events.filter((event) => event.method === "Network.requestWillBeSent" && event.params.request.url.includes("/api/"));
    const callsBefore = apiCalls().length;
    await devtools.open(link);
    await devtools.waitFor("document.getElementById('reveal-button')?.disabled === false", "the reveal page script");
    add("opening the link requests nothing from the API", apiCalls().length === callsBefore, `${apiCalls().length - callsBefore} API requests on page load`);

    // 4. Reveal. The markup must appear as text and run nothing.
    await devtools.evaluate("document.getElementById('reveal-button').click()");
    await devtools.waitFor("!document.getElementById('result').hidden || document.getElementById('reveal-status').textContent !== ''", "the reveal");
    const shown = await devtools.evaluate(`(() => {
      const output = document.getElementById('secret-output');
      return { text: output.textContent, elements: output.children.length, ran: typeof window.__secretRan, hash: location.hash };
    })()`);
    add(
      "a secret containing <script> is shown as text",
      shown.text === PAYLOAD && shown.elements === 0 && shown.ran === "undefined",
      `text matched: ${shown.text === PAYLOAD}; elements created: ${shown.elements}; script ran: ${shown.ran !== "undefined"}`,
    );
    add("the key is removed from the address bar after use", shown.hash === "", `location.hash is "${shown.hash}"`);

    // 5. The key reached the server in no request: not in a URL, a header or
    // a body. Judged from what the server received, and from what the browser
    // reports it sent (leaving out DevTools' own note of the fragment).
    const sent = devtools.events
      .filter((event) => event.method === "Network.requestWillBeSent")
      .map((event) => JSON.stringify({ ...event.params.request, urlFragment: undefined }));
    const leaked = [...received, ...sent].filter((request) => request.includes(key)).length;
    add(
      "the key is in no request",
      key.length > 0 && received.length > 0 && leaked === 0,
      `${received.length} requests received by the server and ${sent.length} reported by the browser; ${leaked} contain the key`,
    );

    // 6. Pasting another link into the same tab changes only the fragment.
    // The page must reload and offer the new secret, not keep showing the old one.
    await devtools.send("Page.navigate", { url: secondLink });
    await devtools.waitFor(
      "location.hash !== '' && document.getElementById('result').hidden && !document.getElementById('reveal-button').disabled",
      "the page to reload for the second link",
    );
    await devtools.evaluate("document.getElementById('reveal-button').click()");
    await devtools.waitFor("!document.getElementById('result').hidden || document.getElementById('reveal-status').textContent !== ''", "the second secret");
    const secondShown = await devtools.evaluate("document.getElementById('secret-output').textContent");
    add("a different link pasted into the same tab replaces the old secret", secondShown === SECOND, `the page showed ${secondShown === SECOND ? "the second secret" : "something else"}`);

    // 7. Nothing so far should have logged an error or a policy violation.
    // (Checked here because the next step makes the browser log the 404 it expects.)
    const before = problems();
    add("no console error or CSP violation in normal use", before.length === 0, before.length === 0 ? "none recorded" : before.join(" | ").slice(0, 300));

    // 8. The first link is dead afterwards.
    await devtools.open("about:blank");
    await devtools.open(link);
    await devtools.waitFor("document.getElementById('reveal-button')?.disabled === false", "the reveal page again");
    await devtools.evaluate("document.getElementById('reveal-button').click()");
    await devtools.waitFor("document.getElementById('reveal-status').textContent !== ''", "the second reveal");
    const secondStatus = await devtools.evaluate("document.getElementById('reveal-status').textContent");
    add("a second visit shows no secret", /already opened/.test(secondStatus), `status: "${secondStatus.slice(0, 60)}..."`);

    // 9. Negative control: the browser really enforces the policy.
    const probe = await devtools.evaluate(`(async () => {
      const violations = [];
      document.addEventListener('securitypolicyviolation', (event) => violations.push(event.effectiveDirective));
      const script = document.createElement('script');
      script.textContent = 'window.__inlineRan = true;';
      document.head.append(script);
      const crossOrigin = await fetch('https://example.invalid/').then(() => 'allowed', () => 'blocked');
      await new Promise((resolve) => setTimeout(resolve, 200));
      return { inlineRan: window.__inlineRan === true, crossOrigin, violations };
    })()`);
    add(
      "negative control: the browser blocks inline script and other origins",
      !probe.inlineRan && probe.crossOrigin === "blocked" && probe.violations.some((v) => v.startsWith("script-src")) && probe.violations.includes("connect-src"),
      `inline script ran: ${probe.inlineRan}; request to another origin: ${probe.crossOrigin}; violations reported: ${probe.violations.join(", ")}`,
    );
  } catch (error) {
    add("browser run completed", false, String(error?.message ?? error));
  } finally {
    const exited = new Promise((resolve) => browser.once("exit", resolve));
    await devtools?.send("Browser.close", {}, null).catch(() => {});
    await Promise.race([exited, sleep(5000)]);
    if (browser.exitCode === null) {
      browser.kill();
    }
    await server.close();
    await sleep(500);
    await rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 }).catch(() => {});
  }
  return { pass: checks.every((check) => check.pass), browser: version, server: "local stand-in, emulator mode", checks };
}

if (wantsJson()) {
  // The functions log to stdout. Keep stdout for the JSON result.
  console.log = (...args) => console.error(...args);
}
const result = await runBrowserCheck();
finish(result, (r) =>
  [
    `Browser check (${r.browser ?? "no browser"}, against the ${r.server ?? "local stand-in"})`,
    ...r.checks.map((check) => `  ${mark(check.pass)}  ${check.name}: ${check.detail}`),
    `Result: ${r.pass ? "PASS" : "FAIL"}`,
  ].join("\n"),
);
