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
// It needs the host permission: without it, a site's Cross-Origin-Resource-Policy
// header fails the request too. A redirect is an answer, so it is not followed.
async function connectionTrusted(origin, tabId) {
  if (SECURE_CONTEXT_HTTP.test(origin)) return true; // no TLS involved
  if (!origin.startsWith("https://")) return false;
  if (api.webRequest?.getSecurityInfo) {
    const page = pages.get(tabId);
    return page?.origin === origin && page.trusted; // unknown counts as untrusted
  }
  try {
    await fetch(origin + "/", { method: "HEAD", redirect: "manual", credentials: "omit", cache: "no-store" });
    return true;
  } catch {
    return false;
  }
}

// --- The account chooser ---
//
// A popup window of the extension's own page: the site can neither draw into it
// nor script it.

const CHOOSER = api.runtime.getURL("chooser.html");
const choosers = new Map(); // id -> { question, choose }

// Opens the chooser and calls reply once with an account index, or null when the
// window is closed. Returns a function that closes the window.
function openChooser(question, tab, reply) {
  const id = crypto.randomUUID();
  let windowId;
  // The window can close before its page connects, so a closed port alone would miss it.
  const removed = (closed) => {
    if (closed !== windowId) return;
    windowId = undefined;
    choosers.get(id)?.choose(null);
  };
  api.windows.onRemoved.addListener(removed);
  const close = () => {
    choosers.delete(id);
    api.windows.onRemoved.removeListener(removed);
    if (windowId !== undefined) api.windows.remove(windowId).catch(() => {});
    windowId = undefined;
  };
  choosers.set(id, {
    question,
    choose: (choice) => {
      if (!choosers.has(id)) return;
      close();
      reply(choice);
    },
  });
  // Tall enough for the accounts, up to a point; the list scrolls beyond it.
  const width = 410, height = Math.min(660, 274 + 78 * question.accounts.length);
  api.windows.get(tab.windowId)
    .then((w) => ({ left: Math.round(w.left + (w.width - width) / 2), top: Math.round(w.top + (w.height - height) / 3) }))
    .catch(() => ({}))
    .then((where) => api.windows.create({ url: `${CHOOSER}#${id}`, type: "popup", width, height, focused: true, ...where }))
    .then((w) => {
      if (choosers.has(id)) windowId = w.id;
      else api.windows.remove(w.id).catch(() => {}); // cancelled while opening
    })
    .catch(() => choosers.get(id)?.choose(null));
  return close;
}

function serveChooser(port) {
  const { sender } = port;
  const entry = choosers.get(port.name.slice("chooser:".length));
  if (sender.id !== api.runtime.id || !sender.url?.startsWith(CHOOSER) || !entry) {
    port.disconnect();
    return;
  }
  port.postMessage(entry.question);
  port.onMessage.addListener(({ choice }) => {
    entry.choose(Number.isInteger(choice) ? choice : null);
  });
  port.onDisconnect.addListener(() => entry.choose(null));
}

api.runtime.onConnect.addListener((page) => {
  if (page.name.startsWith("chooser:")) return serveChooser(page);
  const { sender } = page;
  const fail = (name, message, fallback) => {
    page.postMessage({ error: { name, message, fallback } });
    page.disconnect();
  };
  // The page went away or cancelled: stopping the host closes the dialogs. This
  // can happen before the host starts, while the connection is being checked.
  let host;
  let gone = false;
  let closeChooser = () => {};
  page.onDisconnect.addListener(() => {
    gone = true;
    closeChooser();
    host?.disconnect();
  });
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
    if (gone) return;
    host = api.runtime.connectNative("com.davidanastasov.signet");
    let answered = false;
    host.onMessage.addListener((answer) => {
      if (answer.choose) {
        closeChooser = openChooser(answer.choose, sender.tab, (choice) => host.postMessage({ choice }));
        return;
      }
      answered = true;
      closeChooser();
      page.postMessage(answer);
      host.disconnect();
    });
    host.onDisconnect.addListener(() => {
      closeChooser();
      const error = api.runtime.lastError ?? host.error;
      if (!answered) fail("NotAllowedError", `The passkey host stopped. ${error?.message ?? ""}`, true);
    });
    host.postMessage({ command: request.command, origin, options: request.options });
  });
});
