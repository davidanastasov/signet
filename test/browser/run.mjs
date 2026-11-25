// Register and log in with the real extension, native host, daemon and a real
// browser, all headless, with a throwaway home directory, a private bus and a
// software TPM. Usage: node test/browser/run.mjs [firefox] [brave]
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";

const root = new URL("../..", import.meta.url).pathname;
const pin = "browser-test-pin";
const children = [];
const start = (cmd, args, options = {}) => {
  const child = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"], ...options });
  child.log = "";
  children.push(child);
  child.stderr?.on("data", (d) => (child.log += d));
  return child;
};
const line = (stream, pattern = /(.+)\n/) =>
  new Promise((resolve, reject) => {
    let text = "";
    stream.on("data", (d) => {
      text += d;
      const m = text.match(pattern);
      if (m) resolve(m[1]);
    });
    stream.on("end", () => reject(new Error(`no match for ${pattern} in: ${text}`)));
  });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(what, check) {
  for (let i = 0; i < 300; i++) {
    if (await check()) return;
    await sleep(50);
  }
  throw new Error(`timed out waiting for ${what}`);
}

// A browser is { open(url), evaluate(expression), close() }.

async function firefox(home, env) {
  const profile = join(home, "profile");
  mkdirSync(profile);
  const child = start("firefox", ["--headless", "--no-remote", "--profile", profile, "--remote-debugging-port", "0"], { env });
  const base = await line(child.stderr, /WebDriver BiDi listening on (ws:\/\/\S+)/);
  const ws = new WebSocket(`${base}/session`);
  await new Promise((resolve, reject) => ((ws.onopen = resolve), (ws.onerror = reject)));
  const send = rpc((text) => ws.send(text), (fn) => (ws.onmessage = (e) => fn(e.data)));
  await send("session.new", { capabilities: {} });
  await send("webExtension.install", { extensionData: { type: "path", path: join(root, "build/webext/firefox") } });
  const { contexts } = await send("browsingContext.getTree", {});
  const context = contexts[0].context;
  return {
    open: (url) => send("browsingContext.navigate", { context, url, wait: "complete" }),
    evaluate: async (expression) => {
      const r = await send("script.evaluate", { expression, target: { context }, awaitPromise: true, userActivation: true });
      if (r.type !== "success") throw new Error(JSON.stringify(r.exceptionDetails));
      return r.result.value;
    },
    close: () => child.kill("SIGKILL"),
  };
}

async function brave(home, env) {
  const child = start("brave", [
    "--headless=new", "--no-first-run", "--disable-gpu", `--user-data-dir=${join(home, ".config/BraveSoftware/Brave-Browser")}`,
    "--remote-debugging-pipe", "--enable-unsafe-extension-debugging", "about:blank",
  ], { env, stdio: ["ignore", "pipe", "pipe", "pipe", "pipe"] });
  let buffer = "";
  const send = rpc((text) => child.stdio[3].write(text + "\0"), (fn) =>
    child.stdio[4].on("data", (d) => {
      buffer += d;
      const parts = buffer.split("\0");
      buffer = parts.pop();
      parts.forEach(fn);
    }));
  await send("Extensions.loadUnpacked", { path: join(root, "build/webext/chromium") });
  await sleep(500);
  const { targetId } = await send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  return {
    open: async (url) => {
      await send("Page.navigate", { url }, sessionId);
      await until("page", async () =>
        (await send("Runtime.evaluate", { expression: "document.readyState + typeof attempt", returnByValue: true }, sessionId)).result.value === "completefunction");
    },
    evaluate: async (expression) => {
      const r = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: true }, sessionId);
      if (r.exceptionDetails) throw new Error(JSON.stringify(r.exceptionDetails));
      return r.result.value;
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

async function test(name, launch) {
  const home = mkdtempSync(join(tmpdir(), `tpm-passkey-${name}-`));
  let browser;
  try {
    const bin = join(home, "bin");
    execFileSync("go", ["build", "-o", bin + "/", "./cmd/...", "./test/browser/rp"], { cwd: root });
    mkdirSync(join(home, "tpm"));
    const sock = join(home, "sock");
    start("swtpm", ["socket", "--tpm2", "--tpmstate", `dir=${home}/tpm`, "--server", `type=unixio,path=${sock}`, "--flags", "not-need-init,startup-clear"],
      { stdio: ["ignore", "ignore", "ignore"] });
    await until("swtpm", () => existsSync(sock));
    const bus = await line(start("dbus-daemon", ["--session", "--nofork", "--print-address"]).stdout);
    const env = {
      ...process.env, HOME: home, XDG_CONFIG_HOME: "", XDG_DATA_HOME: "", XDG_CACHE_HOME: "",
      DBUS_SESSION_BUS_ADDRESS: bus, TPM_PATH: `unix:${sock}`,
      TPM_PASSKEY_STATE: join(home, "state"), TPM_PASSKEY_PINENTRY: pinentry(home), MOZ_HEADLESS: "1",
    };
    delete env.XDG_CONFIG_HOME; delete env.XDG_DATA_HOME; delete env.XDG_CACHE_HOME;
    const answers = (...list) => writeFileSync(join(home, "answers"), list.join("\n") + "\n");
    answers(pin, pin);
    execFileSync(join(bin, "tpm-passkey"), ["pin", "set"], { env });
    execFileSync(join(root, "scripts/install-host.sh"), [join(bin, "tpm-passkey-host")], { env });
    const daemon = start(join(bin, "tpm-passkeyd"), ["-insecure-callers", "-allow", join(bin, "tpm-passkey-host")], { env });
    await until("daemon", () => daemon.log.includes("ready"));
    const url = await line(start(join(bin, "rp"), [], { env }).stdout);

    browser = await launch(home, env);
    await browser.open(url);
    const attempt = async (code) => JSON.parse(await browser.evaluate(`attempt(() => ${code})`));
    const check = async (what, code, want) => {
      const got = await attempt(code);
      try {
        assert.deepEqual(got, want);
      } catch (e) {
        console.error(daemon.log);
        throw e;
      }
      console.log(`${name}: ok: ${what}`);
    };

    await check("platform authenticator reported", "PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()", true);
    answers(pin);
    await check("register, UV and discoverable required", "register()",
      { ok: true, instance: true, attachment: "platform", transports: ["internal"] });
    assert.match(readFileSync(join(home, "log"), "utf8"), /SETDESC Create a passkey for%0Alocalhost%0AAccount: alice/);
    answers(pin);
    await check("passwordless login", "login()", { ok: true, uv: true, count: 1 });
    answers("wrong-pin", pin);
    await check("login after one wrong PIN", "login()", { ok: true, uv: true, count: 2 });
    answers(pin);
    const again = await attempt("register()");
    assert.equal(again.exception, "InvalidStateError");
    console.log(`${name}: ok: excluded credential`);
    answers("CANCEL");
    assert.equal((await attempt("register()")).exception, "NotAllowedError");
    console.log(`${name}: ok: cancel with attachment "platform"`);
    const other = await attempt("navigator.credentials.get({publicKey: {challenge: new Uint8Array(32), rpId: 'example.com'}})");
    assert.equal(other.exception, "SecurityError");
    console.log(`${name}: ok: other site's RP ID refused`);

    // A page that talks to the bridge itself cannot choose its origin.
    const forged = await attempt(`new Promise((resolve) => {
      const id = "forged";
      addEventListener("message", (e) => e.data.tpmPasskey === "response" && e.data.id === id && resolve(e.data.answer.error.name));
      postMessage({tpmPasskey: "request", id, command: "get", origin: "https://example.com", options: {challenge: "AAAA", rpId: "example.com"}});
    })`);
    assert.equal(forged, "SecurityError");
    console.log(`${name}: ok: forged origin refused`);

    answers("HANG");
    const aborted = await attempt(`new Promise((resolve, reject) => {
      const c = new AbortController();
      setTimeout(() => c.abort(), 1500);
      post("/login/begin").then((o) => navigator.credentials.get({publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(o.publicKey), signal: c.signal})).then(resolve, reject);
    })`);
    assert.equal(aborted.exception, "AbortError");
    assert.ok(existsSync(join(home, "hanging")), "the dialog was not open");
    const pid = readFileSync(join(home, "hanging"), "utf8").trim();
    await until("the dialog to close", () => !existsSync(`/proc/${pid}`));
    console.log(`${name}: ok: abort closes the dialog`);
    answers(pin);
    await check("login after abort", "login()", { ok: true, uv: true, count: 4 });
  } finally {
    browser?.close();
    for (const c of children.splice(0)) c.kill("SIGKILL");
    await sleep(300);
    rmSync(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
}

const all = { firefox, brave };
const names = process.argv.slice(2);
execFileSync(join(root, "scripts/webext.sh"));
let failed = false;
for (const name of names.length ? names : Object.keys(all)) {
  try {
    await Promise.race([test(name, all[name]), sleep(90_000).then(() => { throw new Error("timeout"); })]);
  } catch (e) {
    failed = true;
    console.error(`${name}: FAILED:`, e);
    for (const c of children.splice(0)) c.kill("SIGKILL");
  }
}
process.exit(failed ? 1 : 0);
