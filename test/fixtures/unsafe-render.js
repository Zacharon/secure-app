// NEGATIVE-CONTROL FIXTURE. The wrong way to show a secret: parse it as HTML.
// The real code is renderSecret in public/js/reveal-page.js, which uses
// textContent. The tests must show that this version runs script and that the
// lint rules reject it. Nothing in the app imports this file.

export function renderSecretUnsafely(element, plaintext) {
  const fragment = element.ownerDocument.createRange().createContextualFragment(plaintext);
  element.replaceChildren(fragment);
}

export function renderSecretWithInnerHtml(element, plaintext) {
  element.innerHTML = plaintext;
}
