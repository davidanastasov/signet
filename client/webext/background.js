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

async function certificateTrusted(requestId) {
  try {
    const info = await api.webRequest.getSecurityInfo(requestId, {});
    return info.state === "secure" && !info.overridableErrorCategory &&
      !info.isUntrusted && !info.isDomainMismatch && !info.isNotValidAtThisTime;
  } catch {
    return false;
  }
}

if (api.webRequest?.getSecurityInfo) {
  api.webRequest.onHeadersReceived.addListener(
    async (details) => {
      const trusted = await certificateTrusted(details.requestId);
      pages.set(details.tabId, { origin: new URL(details.url).origin, trusted });
      return {};
    },
    { urls: ["https://*/*"], types: ["main_frame"] },
    ["blocking"],
  );
  // The extension's own request for a list of related origins (below).
  api.webRequest.onHeadersReceived.addListener(
    async (details) => {
      if (!details.originUrl?.startsWith(api.runtime.getURL(""))) return {}; // a page's request
      return { cancel: !(await certificateTrusted(details.requestId)) };
    },
    { urls: ["https://*/.well-known/webauthn"], types: ["xmlhttprequest"] },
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

// --- Related origins ---
//
// The list an RP ID publishes of other origins that may use it (WebAuthn Level 3,
// 5.11), or null. The native host asks for it and decides; this only fetches.
const MAX_LIST = 256 * 1024;

async function relatedOrigins(rpId) {
  try {
    const response = await fetch(`https://${rpId}/.well-known/webauthn`, {
      credentials: "omit", referrerPolicy: "no-referrer", cache: "no-store", signal: AbortSignal.timeout(3000),
      redirect: "error", // shortcut: no redirects, as fetch cannot show that every hop was HTTPS; revisit if a site needs one
    });
    const type = response.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase();
    if (response.status !== 200 || type !== "application/json") return null;
    const decoder = new TextDecoder();
    let text = "", size = 0;
    const reader = response.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > MAX_LIST) {
        reader.cancel().catch(() => {});
        return null;
      }
      text += decoder.decode(value, { stream: true });
    }
    const { origins } = JSON.parse(text + decoder.decode());
    return Array.isArray(origins) && origins.every((o) => typeof o === "string") ? origins : null;
  } catch {
    return null;
  }
}

// --- The toolbar button ---
//
// A page's conditional request (autofill) with a passkey here is offered as a badge on
// the extension's button: an extension cannot add to the browser's own autofill list.
// The button opens the chooser as a panel, which the browser draws and only the user opens.
const offers = new Map(); // tab id -> chooser id
api.action.disable();

// Shows the offer and calls accept with an account index on every pick. The accounts are here
// before the user opens the panel, so it has nothing to wait for. Closing the panel
// changes nothing. The badge has the panel's colours (chooser.css). Returns a function
// that withdraws the offer and closes the panel.
function showOffer(tabId, offer, dark, accept) {
  const id = `panel-${crypto.randomUUID()}`;
  let panel;
  const show = (text, title, popup, state) =>
    Promise.all([api.action.setBadgeText({ tabId, text }), api.action.setTitle({ tabId, title }),
      api.action.setPopup({ tabId, popup }), api.action[state](tabId)]).catch(() => {}); // the tab is gone
  const withdraw = () => {
    if (!choosers.delete(id)) return;
    panel?.disconnect();
    if (offers.get(tabId) !== id) return; // a newer request's offer
    offers.delete(tabId);
    show("", "Signet", "", "disable");
  };
  choosers.set(id, (port) => {
    panel = port;
    port.postMessage(offer);
    port.onMessage.addListener(({ choice }) => {
      if (Number.isInteger(choice) && choosers.has(id)) accept(choice);
    });
  });
  offers.set(tabId, id);
  api.action.setBadgeBackgroundColor({ tabId, color: dark ? "#181212" : "#f7f3f3" }).catch(() => {});
  api.action.setBadgeTextColor({ tabId, color: dark ? "#e5323f" : "#c8102e" }).catch(() => {});
  show(String(offer.accounts.length), `Sign in to ${offer.rpId} with a passkey`, `${CHOOSER}#${id}`, "enable");
  return withdraw;
}

// --- The account chooser ---
//
// The extension's own page, in a popup window or the button's panel: the site can
// neither draw into it nor script it.

const CHOOSER = api.runtime.getURL("chooser.html");
const CHECK_HEIGHT = 476; // the window during a face check: one account and the camera
const VERIFIED_MS = 1100; // how long the checkmark stays
const choosers = new Map(); // id -> what to do with the port of the page that opened

// Opens the window and calls reply with an answer: an account and a method, or
// a null choice when the window is closed. That ends it, unless a face check
// starts: the window then stays open, and the user may still switch to the PIN,
// go back to the accounts or close it. Returns functions that close the window: at once, or after a
// moment in which it shows that the face check passed, if there was one.
function openChooser(question, tab, reply) {
  const id = crypto.randomUUID();
  let windowId;
  let checking = question.checking;
  const requester = question.site ? 40 : 0; // the line that names a related site
  // The window can close before its page connects, so a closed port alone would miss it.
  const removed = (closed) => {
    if (closed !== windowId) return;
    windowId = undefined;
    choose({ choice: null });
  };
  api.windows.onRemoved.addListener(removed);
  const close = () => {
    choosers.delete(id);
    api.windows.onRemoved.removeListener(removed);
    if (windowId !== undefined) api.windows.remove(windowId).catch(() => {});
    windowId = undefined;
  };
  const choose = (answer) => {
    if (!choosers.has(id)) return;
    checking = answer.method === "biometric" && !question.create;
    if (!checking && !answer.back) close();
    else if (windowId !== undefined) api.windows.update(windowId, { height: checking ? CHECK_HEIGHT + requester : height }).catch(() => {});
    reply(answer);
  };
  let page;
  choosers.set(id, (port) => {
    page = port;
    port.postMessage(question);
    port.onMessage.addListener(({ choice, method, back }) => choose(Number.isInteger(choice) ? { choice, method } : { choice: null, back }));
    port.onDisconnect.addListener(() => choose({ choice: null }));
  });
  // Tall enough for the accounts, up to a point; the list scrolls beyond it.
  const cards = question.create ? 2 : question.accounts.length;
  const width = 410, height = checking ? CHECK_HEIGHT + requester : Math.min(660, 274 + requester + 78 * cards);
  api.windows.get(tab.windowId)
    .then((w) => ({ left: Math.round(w.left + (w.width - width) / 2), top: Math.round(w.top + (w.height - height) / 3) }))
    .catch(() => ({}))
    .then((where) => api.windows.create({ url: `${CHOOSER}#${id}`, type: "popup", width, height, focused: true, ...where }))
    .then((w) => {
      if (choosers.has(id)) windowId = w.id;
      else api.windows.remove(w.id).catch(() => {}); // cancelled while opening
    })
    .catch(() => choose({ choice: null }));
  const finish = () => {
    if (!checking || !page || !choosers.has(id)) return close(); // closed before, for the PIN dialog
    choosers.delete(id); // nothing the window says matters any more
    page.postMessage({ verified: true });
    setTimeout(close, VERIFIED_MS);
  };
  return { close, finish };
}

function serveChooser(port) {
  const { sender } = port;
  const opened = choosers.get(port.name.slice("chooser:".length));
  if (sender.id !== api.runtime.id || !sender.url?.startsWith(CHOOSER) || !opened) {
    port.disconnect();
    return;
  }
  opened(port);
}

const dialogs = new Map(); // tab id -> cancels the tab's create or get, which may show a dialog

api.runtime.onConnect.addListener((page) => {
  if (page.name.startsWith("chooser:")) return serveChooser(page);
  const { sender } = page;
  let cancel;
  const forget = () => {
    if (dialogs.get(sender.tab?.id) === cancel) dialogs.delete(sender.tab?.id);
  };
  const fail = (name, message, fallback) => {
    forget();
    page.postMessage({ error: { name, message, fallback } });
    page.disconnect();
  };
  // The page went away or cancelled: stopping the host closes the dialogs. This
  // can happen before the host starts, while the connection is being checked.
  let host;
  let gone = false;
  let chooser;
  let withdrawOffer = () => {};
  page.onDisconnect.addListener(() => {
    gone = true;
    forget();
    chooser?.close();
    withdrawOffer();
    host?.disconnect();
  });
  page.onMessage.addListener(async (request) => {
    if (sender.id !== api.runtime.id || sender.frameId !== 0 || !sender.tab) {
      return fail("NotAllowedError", "Only top-level pages may use passkeys.", true);
    }
    const asksUser = request.command !== "info";
    if (asksUser && request.command !== "conditional" && !sender.tab.active) {
      return fail("NotAllowedError", "The page is in the background.", false);
    }
    const origin = sender.origin ?? new URL(sender.url).origin;
    if (asksUser && !(await connectionTrusted(origin, sender.tab.id))) {
      return fail("NotAllowedError", "The connection to this site is not trusted.", true);
    }
    if (gone) return;
    host = api.runtime.connectNative("com.davidanastasov.signet");
    let answered = false;
    host.onMessage.addListener(async (answer) => {
      if (answer.related) {
        const origins = await relatedOrigins(answer.related.rpId);
        if (!gone && !answered) host.postMessage({ origins });
        return;
      }
      if (answer.offer) {
        withdrawOffer = showOffer(sender.tab.id, answer.offer, request.dark, (choice) => {
          dialogs.get(sender.tab.id)?.(); // one dialog per page
          host.postMessage({ choice });
        });
        return;
      }
      if (answer.choose) {
        chooser = openChooser(answer.choose, sender.tab, (reply) => host.postMessage(reply));
        return;
      }
      if (answer.close) return chooser?.close(); // the PIN dialog is next
      answered = true;
      if (answer.result) chooser?.finish();
      else chooser?.close();
      chooser = undefined; // the page may go away now; the checkmark stays its moment
      withdrawOffer();
      page.postMessage(answer);
      host.disconnect();
    });
    host.onDisconnect.addListener(() => {
      chooser?.close();
      withdrawOffer();
      const error = api.runtime.lastError ?? host.error;
      if (answered) return;
      answered = true;
      fail("NotAllowedError", `The passkey host stopped. ${error?.message ?? ""}`, true);
    });
    if (asksUser && request.command !== "conditional") {
      cancel = () => {
        answered = true;
        chooser?.close();
        host.disconnect();
        fail("AbortError", "A newer request replaced this one.", false);
      };
      dialogs.set(sender.tab.id, cancel);
    }
    host.postMessage({ command: request.command, origin, options: request.options });
  });
});
