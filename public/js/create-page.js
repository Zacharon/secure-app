// Behaviour of the create page (public/index.html).
//
// Every piece of text is written with textContent or as a form value. Nothing
// on this page is ever parsed as HTML.

import { ApiError, createSecret } from "./api.js";
import { SecretTooLargeError, buildFragment, encryptSecret, redemptionProof, utf8ByteLength } from "./crypto.js";
import { LIMITS } from "./limits.js";

const MESSAGES = {
  empty: "Type a secret first.",
  too_large: `That is too long. The limit is ${LIMITS.maxPlaintextBytes} bytes.`,
  rate_limited: "Too many requests from this network. Wait a minute and try again.",
  intake_closed: "New secrets are not being accepted right now.",
  network: "No link was received. The secret may already be stored.",
  unexpected: "The server refused the request or sent an incomplete reply. We could not confirm whether the secret was stored.",
  no_crypto: "This browser could not encrypt the secret. Nothing was sent.",
};

export function initCreatePage({ document, location, fetchImpl, clipboard }) {
  const form = document.getElementById("create-form");
  const input = document.getElementById("secret-input");
  const ttl = document.getElementById("ttl-select");
  const counter = document.getElementById("byte-counter");
  const submit = document.getElementById("create-button");
  const status = document.getElementById("create-status");
  const result = document.getElementById("result");
  const link = document.getElementById("link-output");
  const expiry = document.getElementById("expiry-note");
  const copy = document.getElementById("copy-button");
  const again = document.getElementById("again-button");

  function updateCounter() {
    const used = utf8ByteLength(input.value);
    counter.textContent = `${used} / ${LIMITS.maxPlaintextBytes} bytes`;
    counter.classList.toggle("over", used > LIMITS.maxPlaintextBytes);
  }

  async function onSubmit(event) {
    event.preventDefault();
    status.textContent = "";
    const plaintext = input.value;
    if (plaintext.length === 0) {
      status.textContent = MESSAGES.empty;
      return;
    }
    submit.disabled = true;
    try {
      const { ciphertext, iv, key } = await encryptSecret(plaintext);
      const { verifierHash } = await redemptionProof(key);
      const { id, expiresAt } = await createSecret(
        { v: LIMITS.version, ciphertext, iv, ttl: Number(ttl.value), verifierHash },
        fetchImpl,
      );
      // The key goes after "#". Browsers do not send that part to any server.
      link.value = `${location.origin}/s/#${buildFragment(id, key)}`;
      expiry.textContent = `An unread secret expires on ${new Date(expiresAt * 1000).toUTCString()}.`;
      input.value = "";
      updateCounter();
      form.hidden = true;
      result.hidden = false;
      link.focus();
      link.select();
    } catch (error) {
      if (error instanceof SecretTooLargeError) {
        status.textContent = MESSAGES.too_large;
      } else if (error instanceof ApiError) {
        status.textContent = MESSAGES[error.code] ?? MESSAGES.unexpected;
      } else {
        status.textContent = MESSAGES.no_crypto;
      }
    } finally {
      submit.disabled = false;
    }
  }

  async function onCopy() {
    try {
      await clipboard.writeText(link.value);
      copy.textContent = "Copied";
    } catch {
      link.focus();
      link.select();
      copy.textContent = "Press Ctrl+C";
    }
  }

  function onAgain() {
    link.value = "";
    expiry.textContent = "";
    copy.textContent = "Copy link";
    result.hidden = true;
    form.hidden = false;
    input.focus();
  }

  form.addEventListener("submit", onSubmit);
  input.addEventListener("input", updateCounter);
  copy.addEventListener("click", onCopy);
  again.addEventListener("click", onAgain);
  updateCounter();
  // The button starts disabled in the HTML, so it cannot be pressed before
  // this script is ready to encrypt.
  submit.disabled = false;
}
