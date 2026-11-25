// Starts the native host, one per request, and adds the origin. The origin comes
// from the browser, never from the page.
const api = globalThis.browser ?? globalThis.chrome;

api.runtime.onConnect.addListener((page) => {
  const { sender } = page;
  const fail = (name, message, fallback) => {
    page.postMessage({ error: { name, message, fallback } });
    page.disconnect();
  };
  page.onMessage.addListener((request) => {
    if (sender.id !== api.runtime.id || sender.frameId !== 0 || !sender.tab) {
      return fail("NotAllowedError", "Only top-level pages may use passkeys.", true);
    }
    const asksUser = request.command !== "info";
    if (asksUser && !sender.tab.active) {
      return fail("NotAllowedError", "The page is in the background.", false);
    }
    const origin = sender.origin ?? new URL(sender.url).origin;
    const host = api.runtime.connectNative("io.github.davidanastasov.tpm_passkey");
    let answered = false;
    host.onMessage.addListener((answer) => {
      answered = true;
      page.postMessage(answer);
      host.disconnect();
    });
    host.onDisconnect.addListener(() => {
      const error = api.runtime.lastError ?? host.error;
      if (!answered) fail("NotAllowedError", `The passkey host stopped. ${error?.message ?? ""}`, true);
    });
    // The page went away or cancelled: stopping the host closes the dialog.
    page.onDisconnect.addListener(() => host.disconnect());
    host.postMessage({ command: request.command, origin, options: request.options });
  });
});
