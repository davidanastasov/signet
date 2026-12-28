// Runs next to the page, out of its reach, and passes messages on. One port per
// request: closing it cancels the request.
const api = globalThis.browser ?? globalThis.chrome;
const ports = new Map();

window.addEventListener("message", (event) => {
  if (event.source !== window || event.origin !== window.origin) return;
  const { signet: type, id, command, options } = event.data ?? {};
  if (typeof id !== "string") return;
  if (type === "cancel") {
    ports.get(id)?.disconnect();
    ports.delete(id);
  }
  if (type !== "request" || ports.has(id)) return;

  let port;
  const finish = (answer) => {
    if (!ports.delete(id)) return; // answered or cancelled already
    port?.disconnect();
    // A conditional request is answered only with a passkey: a refusal would tell the page that there is none here.
    // A SecurityError only says that the page may not use this RP ID.
    if (command === "conditional" && !answer.result && answer.error.name !== "SecurityError") return;
    window.postMessage({ signet: "response", id, answer }, window.origin);
  };
  const unavailable = { error: { name: "NotAllowedError", message: "The passkey service is not available.", fallback: true } };
  ports.set(id, { disconnect: () => port?.disconnect() });
  try {
    port = api.runtime.connect();
    port.onMessage.addListener(finish);
    port.onDisconnect.addListener(() => finish(unavailable));
    // The theme is for the badge: Chromium's background script cannot ask for it.
    port.postMessage({ command, options, dark: matchMedia("(prefers-color-scheme: dark)").matches });
  } catch {
    finish(unavailable); // the extension was reloaded
  }
});
