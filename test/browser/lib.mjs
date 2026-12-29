// Runs the real extension, native host and daemon in a real headless browser,
// with a throwaway home directory, a private bus and a software TPM. The native
// host shows the PIN dialog, so the fake pinentry reaches it through the
// browser's environment.
//
// Isolation matters: the bus must not activate services (dbusapi/dbustest/bus.conf), and the
// browsers get no display and none of the session's environment. With the stock
// session configuration, a browser asking for secret storage starts ksecretd on
// the real home and display, which asks the user for the wallet password.
import { spawn, execFileSync } from "node:child_process";
import { createServer } from "node:net";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const root = new URL("../..", import.meta.url).pathname;
export const pin = "browser-test-pin";
export const children = [];
export const trustedKeys = []; // public key hashes of test certificates that Brave accepts as trusted
export const otherExtensions = []; // folders of extensions that Brave loads next to ours
export const network = {}; // proxyPort: a proxy for all HTTPS; authority: a certificate file that Firefox trusts
export const start = (cmd, args, options = {}) => {
  const child = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"], ...options });
  child.log = "";
  children.push(child);
  child.stderr?.on("data", (d) => (child.log += d));
  return child;
};
export const line = (stream, pattern = /(.+)\n/) =>
  new Promise((resolve, reject) => {
    let text = "";
    stream.on("data", (d) => {
      text += d;
      const m = text.match(pattern);
      if (m) resolve(m[1]);
    });
    stream.on("end", () => reject(new Error(`no match for ${pattern} in: ${text}`)));
  });
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export async function until(what, check) {
  for (let i = 0; i < 300; i++) {
    if (await check()) return;
    await sleep(50);
  }
  throw new Error(`timed out waiting for ${what}`);
}

// A browser is { open(url), evaluate(expression), chooser(expression), button(click), close() }.
// button returns the badge and title of the extension's toolbar button, after opening its panel if asked;
// chooser then runs in the panel.
// chooser runs an expression in the account chooser window once it is open.

// Run in the chooser: what it shows, then a click on the account named, or a
// close. The action waits a moment so the answer leaves first.
export const inChooser = (action) => `(() => {
  const cards = [...document.querySelectorAll(".card")];
  if (!cards.length) return null;
  const shown = {
    site: document.querySelector(".site").textContent, accounts: cards.map((c) => c.innerText.split("\\n")),
    button: document.getElementById("cancel").textContent, height: window.outerHeight,
  };
  setTimeout(() => { ${action} }, 50);
  return JSON.stringify(shown);
})()`;
// Runs in the window during a face check: what it shows, then an action.
export const whileChecking = (action = "") => `(() => {
  if (document.getElementById("checking").hidden) return null;
  const shown = { title: document.getElementById("choose").textContent, status: document.getElementById("status").textContent,
    cards: document.querySelectorAll("li:not([hidden])").length, height: window.outerHeight };
  setTimeout(() => { ${action} }, 50);
  return JSON.stringify(shown);
})()`;
export const pick = (name) => inChooser(`[...document.querySelectorAll(".card")].find((c) => c.querySelector(".name").textContent === ${JSON.stringify(name)}).click()`);

async function firefox(home, env) {
  const profile = join(home, "profile");
  mkdirSync(profile);
  if (network.authority) {
    const db = ["-d", `sql:${profile}`];
    execFileSync("certutil", ["-N", ...db, "--empty-password"]);
    execFileSync("certutil", ["-A", ...db, "-n", "test", "-t", "C,,", "-i", network.authority]);
  }
  // Only the profile's own add-ons: over a Signet installed for the whole system, the test's copy
  // would count as an update and get no host permissions.
  const prefs = { "extensions.enabledScopes": 1 };
  if (network.proxyPort) {
    Object.assign(prefs, { "network.proxy.type": 1, "network.proxy.ssl": "127.0.0.1", "network.proxy.ssl_port": network.proxyPort });
  }
  writeFileSync(join(profile, "user.js"), Object.entries(prefs).map(([k, v]) => `user_pref("${k}", ${JSON.stringify(v)});\n`).join(""));
  // System access lets the test reach the extension's own pages (the account chooser).
  const child = start("firefox", ["--headless", "--no-remote", "--profile", profile, "--remote-debugging-port", "0"],
    { env: { ...env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: "1" } });
  const base = await line(child.stderr, /WebDriver BiDi listening on (ws:\/\/\S+)/);
  const ws = new WebSocket(`${base}/session`);
  await new Promise((resolve, reject) => ((ws.onopen = resolve), (ws.onerror = reject)));
  const send = rpc((text) => ws.send(text), (fn) => (ws.onmessage = (e) => fn(e.data)));
  await send("session.new", { capabilities: {} });
  await send("webExtension.install", { extensionData: { type: "path", path: join(root, "client/build/webext/firefox") } });
  const { contexts } = await send("browsingContext.getTree", {});
  const context = contexts[0].context;
  // WebDriver does not list the toolbar button's panel, so this goes through the browser's own window.
  const inPanel = async (expression) => {
    const { contexts } = await send("browsingContext.getTree", { "moz:scope": "chrome" });
    const script = `const box = new Cu.Sandbox(content, { sandboxPrototype: content });
      sendAsyncMessage("signet-test", content.location.href.includes("/chooser.html") ? Cu.evalInSandbox(${JSON.stringify(expression)}, box) : null);`;
    const r = await send("script.evaluate", { target: { context: contexts[0].context }, awaitPromise: true, expression: `new Promise((resolve) => {
      const mm = document.querySelector(".webextension-popup-browser")?.messageManager;
      if (!mm) return resolve(null);
      setTimeout(() => resolve(null), 1000);
      mm.addMessageListener("signet-test", function got(m) { mm.removeMessageListener("signet-test", got); resolve(m.data); });
      mm.loadFrameScript("data:,${encodeURIComponent(script).replace(/'/g, "%27")}", false);
    })` });
    return r.result?.value;
  };
  return {
    open: (url) => send("browsingContext.navigate", { context, url, wait: "complete" }),
    evaluate: async (expression) => {
      const r = await send("script.evaluate", { expression, target: { context }, awaitPromise: true, userActivation: true });
      if (r.type !== "success") throw new Error(JSON.stringify(r.exceptionDetails));
      return r.result.value;
    },
    chooser: async (expression) => {
      let shown;
      await until("the chooser", async () => {
        const { contexts } = await send("browsingContext.getTree", {});
        const chooser = contexts.find((c) => c.url.includes("/chooser.html"));
        if (!chooser) return typeof (shown = await inPanel(expression)) === "string";
        const r = await send("script.evaluate", { expression, target: { context: chooser.context }, awaitPromise: false }).catch(() => null);
        shown = r?.result?.value;
        return typeof shown === "string";
      });
      return JSON.parse(shown);
    },
    button: async (click = false) => {
      const { contexts } = await send("browsingContext.getTree", { "moz:scope": "chrome" });
      const r = await send("script.evaluate", { target: { context: contexts[0].context }, awaitPromise: false, expression: `(() => {
        const id = "signet_davidanastasov_com-browser-action";
        // As pinned by the user; it starts in the extensions menu, where only an open menu takes clicks.
        if (CustomizableUI.getPlacementOfWidget(id)?.area !== "nav-bar") CustomizableUI.addWidgetToArea(id, "nav-bar");
        const widget = CustomizableUI.getWidget(id).forWindow(window).node;
        const button = widget.querySelector(".unified-extensions-item-action-button");
        const shown = { badge: button.getAttribute("badge") ?? "", title: JSON.parse(button.dataset.l10nArgs).extensionTitle, enabled: !button.hasAttribute("disabled") };
        if (${click}) button.doCommand();
        return JSON.stringify(shown);
      })()` });
      if (r.type !== "success") throw new Error(JSON.stringify(r.exceptionDetails));
      return JSON.parse(r.result.value);
    },
    // Clicks through a certificate warning as a user would: Advanced, then Accept the Risk.
    clickThrough: async (url) => {
      await send("browsingContext.navigate", { context, url, wait: "complete" }).catch(() => {});
      const card = "document.querySelector('net-error-card')?.shadowRoot";
      const value = async (expression) =>
        (await send("script.evaluate", { expression, target: { context }, awaitPromise: true })).result?.value;
      await until("warning page", async () => (await value(`!!${card}?.querySelector('#advanced-button')`)) === true);
      await value(`${card}.querySelector('#advanced-button').click()`);
      await until("accept button", async () => (await value(`${card}.querySelector('#exception-button')?.disabled === false`)) === true);
      await value(`${card}.querySelector('#exception-button').click()`);
      await until("the page", async () => (await value("document.readyState + !!window.isSecureContext + !document.querySelector('net-error-card')")) === "completetruetrue");
    },
    // With no authenticator its own WebAuthn already refuses at once.
    nativeRefuses: async () => async () => {},
    close: () => child.kill("SIGKILL"),
  };
}

async function brave(home, env) {
  const child = start("brave", [
    "--headless=new", "--password-store=basic", "--no-first-run", "--disable-gpu", `--user-data-dir=${join(home, ".config/BraveSoftware/Brave-Browser")}`,
    "--remote-debugging-pipe", "--enable-unsafe-extension-debugging",
    ...(trustedKeys.length ? [`--ignore-certificate-errors-spki-list=${trustedKeys}`] : []),
    ...(network.proxyPort ? [`--proxy-server=127.0.0.1:${network.proxyPort}`] : []), "about:blank",
  ], { env, stdio: ["ignore", "pipe", "pipe", "pipe", "pipe"] });
  let buffer = "";
  const send = rpc((text) => child.stdio[3].write(text + "\0"), (fn) =>
    child.stdio[4].on("data", (d) => {
      buffer += d;
      const parts = buffer.split("\0");
      buffer = parts.pop();
      parts.forEach(fn);
    }));
  for (const path of [join(root, "client/build/webext/chromium"), ...otherExtensions]) await send("Extensions.loadUnpacked", { path });
  await sleep(500);
  const { targetId } = await send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  return {
    open: async (url) => {
      await send("Page.navigate", { url }, sessionId);
      await until("page", async () =>
        (await send("Runtime.evaluate", { expression: "document.readyState + location.origin", returnByValue: true }, sessionId)).result.value === "complete" + new URL(url).origin);
    },
    evaluate: async (expression) => {
      const r = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: true }, sessionId);
      if (r.exceptionDetails) throw new Error(JSON.stringify(r.exceptionDetails));
      return r.result.value;
    },
    chooser: async (expression) => {
      let shown;
      await until("the chooser", async () => {
        const { targetInfos } = await send("Target.getTargets", {});
        const chooser = targetInfos.find((t) => t.url.includes("/chooser.html"));
        if (!chooser) return false;
        const { sessionId: s } = await send("Target.attachToTarget", { targetId: chooser.targetId, flatten: true });
        const r = await send("Runtime.evaluate", { expression, returnByValue: true }, s).catch(() => null);
        await send("Target.detachFromTarget", { sessionId: s }).catch(() => {});
        shown = r?.result?.value;
        return typeof shown === "string";
      });
      return JSON.parse(shown);
    },
    button: async (click = false) => {
      const { targetInfos } = await send("Target.getTargets", {});
      const worker = targetInfos.find((t) => t.type === "service_worker" && t.url === "chrome-extension://pphhfphhloaokbfbpfmlcbheffhajedf/background.js");
      const { sessionId: s } = await send("Target.attachToTarget", { targetId: worker.targetId, flatten: true });
      const r = await send("Runtime.evaluate", { awaitPromise: true, returnByValue: true, expression: `(async () => {
        const tab = (await chrome.tabs.query({})).reduce((a, b) => (a.id > b.id ? a : b)); // the one open() made
        const tabId = tab.id;
        const shown = { badge: await chrome.action.getBadgeText({ tabId }), title: await chrome.action.getTitle({ tabId }), enabled: await chrome.action.isEnabled(tabId) };
        if (${click}) await chrome.action.openPopup({ windowId: tab.windowId });
        return shown;
      })()` }, s);
      await send("Target.detachFromTarget", { sessionId: s });
      if (r.exceptionDetails) throw new Error(JSON.stringify(r.exceptionDetails));
      return r.result.value;
    },
    // Clicks through a certificate warning, through the warning page's own controller.
    clickThrough: async (url) => {
      await send("Page.navigate", { url }, sessionId);
      // During the navigation an evaluation may never return, so each try has a time limit.
      const value = (expression) => Promise.race([
        send("Runtime.evaluate", { expression, returnByValue: true }, sessionId).then((r) => r.result?.value),
        sleep(500),
      ]);
      await until("warning page", async () => (await value("typeof certificateErrorPageController")) === "object");
      await value("certificateErrorPageController.proceed()");
      await until("the page", async () => (await value("document.readyState + typeof certificateErrorPageController")) === "completeundefined");
    },
    // The browser's own WebAuthn refuses at once rather than waiting for a device.
    nativeRefuses: async () => {
      await send("WebAuthn.enable", { enableUI: false }, sessionId);
      const { authenticatorId } = await send("WebAuthn.addVirtualAuthenticator", { options: {
        protocol: "ctap2", transport: "usb", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true,
      } }, sessionId);
      return async () => {
        await send("WebAuthn.removeVirtualAuthenticator", { authenticatorId }, sessionId);
        await send("WebAuthn.disable", {}, sessionId);
      };
    },
    close: () => child.kill("SIGKILL"),
  };
}

function rpc(write, listen) {
  let next = 1;
  const pending = new Map();
  listen((text) => {
    const m = JSON.parse(text);
    const p = pending.get(m.id);
    if (!p) return;
    pending.delete(m.id);
    if (m.error) p.reject(new Error(JSON.stringify(m)));
    else p.resolve(m.result);
  });
  return (method, params, sessionId) =>
    new Promise((resolve, reject) => {
      pending.set(next, { resolve, reject });
      write(JSON.stringify({ id: next++, method, params, sessionId }));
    });
}

// A pinentry that answers with the next line of a file: a PIN, CANCEL, or HANG.
function pinentry(dir) {
  const path = join(dir, "pinentry");
  writeFileSync(path, `#!/bin/sh
cd "${dir}"; echo OK
while IFS= read -r l; do
  printf '%s\\n' "$l" >>log
  case $l in
  GETPIN) a=$(head -n 1 answers); sed -i 1d answers
    case $a in
    CANCEL) echo "ERR 83886179 cancelled" ;;
    HANG) echo $$ >hanging; sleep 60 & wait ;;
    *) echo "D $a"; echo OK ;;
    esac ;;
  BYE) echo OK; exit ;;
  *) echo OK ;;
  esac
done
`, { mode: 0o700 });
  return path;
}

// Stands in for signet-verify: answers with face.result, or hangs for "hang".
function verifier(path) {
  const face = { result: "ok", checks: 0, cancelled: 0 };
  face.server = createServer((socket) => {
    face.checks++;
    socket.on("error", () => {});
    socket.on("close", () => face.result === "hang" && face.cancelled++);
    socket.on("data", () => face.result !== "hang" && setTimeout(() => socket.end(`${face.result}\n`), 500));
  }).listen(path);
  return face;
}

// Sets everything up, calls fn, and tears everything down.
// The TPM is a throwaway software one unless tpm names another.
export async function deploy(name, fn, tpm) {
  const home = mkdtempSync(join(tmpdir(), `signet-${name}-`));
  let browser;
  const face = verifier(join(home, "verify"));
  try {
    const bin = join(home, "bin");
    for (const [dir, pkg] of [["authenticator", "./cmd/..."], ["client", "./cmd/..."], ["test/browser", "./rp"]]) {
      execFileSync("go", ["-C", dir, "build", "-tags", "signettest", "-o", bin + "/", pkg], { cwd: root });
    }
    mkdirSync(join(home, "tpm"));
    const sock = join(home, "sock");
    if (!tpm) start("swtpm", ["socket", "--tpm2", "--tpmstate", `dir=${home}/tpm`, "--server", `type=unixio,path=${sock}`, "--flags", "not-need-init,startup-clear"],
      { stdio: ["ignore", "ignore", "ignore"] });
    if (!tpm) await until("swtpm", () => existsSync(sock));
    const bus = await line(start("dbus-daemon", [`--config-file=${join(root, "dbusapi/dbustest/bus.conf")}`, "--nofork", "--print-address"]).stdout);
    // The private bus stands in for both the session and the system bus, so
    // nothing reaches the real ones.
    const env = {
      PATH: process.env.PATH, LANG: process.env.LANG ?? "C.UTF-8", HOME: home, XDG_RUNTIME_DIR: home,
      DBUS_SESSION_BUS_ADDRESS: bus, DBUS_SYSTEM_BUS_ADDRESS: bus, TPM_PATH: tpm ?? `unix:${sock}`,
      SIGNET_STATE: join(home, "state"), SIGNET_PINENTRY: pinentry(home), SIGNET_VERIFY_SOCKET: join(home, "verify"), MOZ_HEADLESS: "1",
    };
    const answers = (...list) => writeFileSync(join(home, "answers"), list.join("\n") + "\n");
    const daemon = start(join(bin, "signetd"), ["-idle", "0"], { env });
    await until("daemon", () => daemon.log.includes("ready"));
    answers(pin, pin);
    execFileSync(join(bin, "signet"), ["pin", "set"], { env });
    execFileSync(join(root, "client/install-host.sh"), [join(bin, "signet-host")], { env });
    browser = await browsers[name](home, env);
    // Opens a page and returns a function that runs code in it.
    const open = async (url) => {
      await browser.open(url);
      return async (code) => JSON.parse(await browser.evaluate(`(async () => {
        const post = async (u, b, method = "POST") => (await fetch(u, {method, body: b && JSON.stringify(b), headers: {"Content-Type": "application/json"}})).json();
        try { return JSON.stringify((await (${code})) ?? null); }
        catch (e) { return JSON.stringify({exception: e.name, message: e.message}); }
      })()`));
    };
    await fn({ home, env, bin, daemon, answers, open, browser, face });
  } catch (e) {
    if (children.length) console.error(children.map((c) => c.log).filter((l) => l?.includes("signet")).join("\n"));
    throw e;
  } finally {
    browser?.close();
    face.server.close();
    for (const c of children.splice(0)) c.kill("SIGKILL");
    await sleep(300);
    rmSync(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
}

export const browsers = { firefox, brave };

// Runs test in each browser named on the command line, or all.
export async function main(test) {
  const names = process.argv.slice(2);
  execFileSync(join(root, "client/webext/build.sh"));
  let failed = false;
  for (const name of names.length ? names : Object.keys(browsers)) {
    try {
      await Promise.race([test(name), sleep(90_000).then(() => { throw new Error("timeout"); })]);
    } catch (e) {
      failed = true;
      console.error(`${name}: FAILED:`, e);
      for (const c of children.splice(0)) c.kill("SIGKILL");
    }
  }
  process.exit(failed ? 1 : 0);
}
