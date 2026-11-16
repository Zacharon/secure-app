import { initRevealPage } from "./reveal-page.js";

initRevealPage({
  document,
  location: window.location,
  history: window.history,
  fetchImpl: (...args) => window.fetch(...args),
  clipboard: navigator.clipboard,
});

// Pasting a different secret link into a tab that already shows this page
// only changes the fragment, which does not reload the page. Reload, so the
// new link is the one on offer and the old secret leaves the screen.
window.addEventListener("hashchange", () => window.location.reload());
