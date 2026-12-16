// Runs next to the page, out of its reach, and passes messages on. One port per
// request: closing it cancels the request.
const api = globalThis.browser ?? globalThis.chrome;
const ports = new Map();

window.addEventListener("message", (event) => {
  if (event.source !== window || event.origin !== window.origin) return;
  const { tpmPasskey: type, id, command, options } = event.data ?? {};
  if (typeof id !== "string") return;
  if (type === "cancel") {
    ports.get(id)?.disconnect();
    ports.delete(id);
  }
  if (type !== "request" || ports.has(id)) return;

  let port;
  const finish = (answer) => {
    if (!ports.delete(id)) return; // answered or cancelled already
    window.postMessage({ tpmPasskey: "response", id, answer }, window.origin);
    port?.disconnect();
  };
  const unavailable = { error: { name: "NotAllowedError", message: "The passkey service is not available.", fallback: true } };
  ports.set(id, { disconnect: () => port?.disconnect() });
  try {
    port = api.runtime.connect();
    port.onMessage.addListener(finish);
    port.onDisconnect.addListener(() => finish(unavailable));
    port.postMessage({ command, options });
  } catch {
    finish(unavailable); // the extension was reloaded
  }
});
