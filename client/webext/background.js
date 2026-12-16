// Starts the native host, one per request, and adds the origin. The origin comes
// from the browser, never from the page.
const api = globalThis.browser ?? globalThis.chrome;

// --- Is the page's connection trusted? ---
//
// The browser's own WebAuthn refuses pages whose certificate warning the user
// clicked through. Replacing navigator.credentials removes that check, so it is
// done here. Anything other than a clear "trusted" hands the request back to the
// browser, which then applies its own rules.

const SECURE_CONTEXT_HTTP = /^http:\/\/(localhost|[^/]+\.localhost)(:\d+)?$/;

// Firefox: the security info of the page's own response. A certificate exception
// also covers requests from extensions, so a test request would not show it.
const pages = new Map(); // tab id -> { origin, trusted }

if (api.webRequest?.getSecurityInfo) {
  api.webRequest.onHeadersReceived.addListener(
    async (details) => {
      let trusted = false;
      try {
        const info = await api.webRequest.getSecurityInfo(details.requestId, {});
        trusted = info.state === "secure" && !info.overridableErrorCategory &&
          !info.isUntrusted && !info.isDomainMismatch && !info.isNotValidAtThisTime;
      } catch {
        // not trusted
      }
      pages.set(details.tabId, { origin: new URL(details.url).origin, trusted });
      return {};
    },
    { urls: ["https://*/*"], types: ["main_frame"] },
    ["blocking"],
  );
  api.tabs.onRemoved.addListener((tab) => pages.delete(tab));
}

// Chromium has no such API. A click-through does not cover requests from
// extensions, so a request of our own fails if the certificate is not trusted.
async function connectionTrusted(origin, tabId) {
  if (SECURE_CONTEXT_HTTP.test(origin)) return true; // no TLS involved
  if (!origin.startsWith("https://")) return false;
  if (api.webRequest?.getSecurityInfo) {
    const page = pages.get(tabId);
    return page?.origin === origin && page.trusted; // unknown counts as untrusted
  }
  try {
    await fetch(origin + "/", { method: "HEAD", mode: "no-cors", credentials: "omit", cache: "no-store" });
    return true;
  } catch {
    return false;
  }
}

api.runtime.onConnect.addListener((page) => {
  const { sender } = page;
  const fail = (name, message, fallback) => {
    page.postMessage({ error: { name, message, fallback } });
    page.disconnect();
  };
  page.onMessage.addListener(async (request) => {
    if (sender.id !== api.runtime.id || sender.frameId !== 0 || !sender.tab) {
      return fail("NotAllowedError", "Only top-level pages may use passkeys.", true);
    }
    const asksUser = request.command !== "info";
    if (asksUser && !sender.tab.active) {
      return fail("NotAllowedError", "The page is in the background.", false);
    }
    const origin = sender.origin ?? new URL(sender.url).origin;
    if (asksUser && !(await connectionTrusted(origin, sender.tab.id))) {
      return fail("NotAllowedError", "The connection to this site is not trusted.", true);
    }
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
