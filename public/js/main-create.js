import { initCreatePage } from "./create-page.js";

initCreatePage({
  document,
  location: window.location,
  fetchImpl: (...args) => window.fetch(...args),
  clipboard: navigator.clipboard,
});
