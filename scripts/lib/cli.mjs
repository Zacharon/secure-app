// Shared plumbing for the command-line scripts: find the repo root, run a
// tool, and print a result as text or as JSON (--json) from the same object.

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

export function wantsJson(argv = process.argv) {
  return argv.includes("--json");
}

/**
 * Where to find an external tool: the environment variable if set, otherwise
 * the bare name, which the operating system looks up on PATH.
 */
export function toolPath(name, envVar) {
  return process.env[envVar] || name;
}

/** True if an executable called `name` is in a PATH folder. Runs nothing. */
export function isOnPath(name) {
  const extensions = process.platform === "win32" ? ["", ".cmd", ".exe", ".bat"] : [""];
  return (process.env.PATH ?? "")
    .split(path.delimiter)
    .filter(Boolean)
    .some((folder) => extensions.some((extension) => existsSync(path.join(folder, name + extension))));
}

/** Run a command and capture its output. `missing` is true if it is not installed. */
export function run(command, args, options = {}) {
  const result = spawnSync(command, args, { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, ...options });
  return {
    status: result.status,
    signal: result.signal ?? null,
    error: result.error ? String(result.error.code ?? result.error.message) : null,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
    missing: result.error?.code === "ENOENT",
  };
}

/** npm is a .cmd file on Windows, which Node will only start through a shell. */
export function runNpm(args, options = {}) {
  return run(`npm ${args.join(" ")}`, [], { shell: true, ...options });
}

export function missingToolMessage(name, envVar) {
  return `${name} was not found on PATH. Install it, or set ${envVar} to the full path of the executable.`;
}

/** Print the result and set the exit code. `result.pass` decides success. */
export function finish(result, renderText) {
  process.stdout.write(wantsJson() ? `${JSON.stringify(result, null, 2)}\n` : `${renderText(result)}\n`);
  process.exitCode = result.pass ? 0 : 1;
}

export const mark = (pass) => (pass ? "PASS" : "FAIL");
