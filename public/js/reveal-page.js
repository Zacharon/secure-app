// Behaviour of the reveal page (public/s/index.html).
//
// Loading the page requests nothing. The secret is fetched only when the
// person presses the button, so a link scanner or a chat preview that opens
// the link does not use it up.
//
// The decrypted secret is written with textContent. It is never parsed as
// HTML, so a secret that contains markup is shown as the characters typed.

import { ApiError, revealSecret } from "./api.js";
import { DecryptError, decryptSecret, parseFragment, redemptionProof } from "./crypto.js";

const MESSAGES = {
  malformed:
    "This link is incomplete. Nothing was requested from the server, so if the secret exists it is still unread. Ask the sender to send the whole link again.",
  not_found:
    "This secret is not available. It was already opened, it expired, or the link is wrong. If you did not open it, tell the sender: someone else may have.",
  undecryptable:
    "This browser could not decrypt the secret. This link has been used. Ask the sender for a new link.",
  rate_limited: "Too many requests from this network. Wait a minute and try again.",
  network: "No secret was received. The link may already have been used. Ask the sender for a new link if needed.",
  unexpected: "No usable secret was received. The link may already have been used. Ask the sender for a new link if needed.",
};

/** Write a decrypted secret into the page as plain text. */
export function renderSecret(element, plaintext) {
  element.textContent = plaintext;
}

export function initRevealPage({ document, location, history, fetchImpl, clipboard }) {
  const prompt = document.getElementById("reveal-prompt");
  const button = document.getElementById("reveal-button");
  const status = document.getElementById("reveal-status");
  const result = document.getElementById("result");
  const output = document.getElementById("secret-output");
  const copy = document.getElementById("copy-button");

  const parsed = parseFragment(location.hash);
  if (parsed === null) {
    prompt.hidden = true;
    status.textContent = MESSAGES.malformed;
    return;
  }

  function forgetLink() {
    // Drop the key from the address bar and from this history entry.
    history.replaceState(null, "", location.pathname);
  }

  async function onReveal() {
    button.disabled = true;
    status.textContent = "";
    let record;
    try {
      // Proves to the server that this browser holds the key, without sending it.
      const { verifier } = await redemptionProof(parsed.key);
      record = await revealSecret(parsed.id, verifier, fetchImpl);
    } catch (error) {
      const code = error instanceof ApiError ? error.code : "unexpected";
      status.textContent = MESSAGES[code] ?? MESSAGES.unexpected;
      if (code === "not_found") {
        prompt.hidden = true;
        forgetLink();
      } else {
        button.disabled = false;
      }
      return;
    }
    prompt.hidden = true;
    forgetLink();
    try {
      renderSecret(output, await decryptSecret(record, parsed.key));
      result.hidden = false;
    } catch (error) {
      status.textContent = error instanceof DecryptError ? MESSAGES.undecryptable : MESSAGES.unexpected;
    }
  }

  async function onCopy() {
    try {
      await clipboard.writeText(output.textContent);
      copy.textContent = "Copied";
    } catch {
      copy.textContent = "Select the text and press Ctrl+C";
    }
  }

  button.addEventListener("click", onReveal);
  copy.addEventListener("click", onCopy);
  // The button starts disabled in the HTML and is enabled only for a complete link.
  button.disabled = false;
}
