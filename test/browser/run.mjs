// Register and log in on a local site that requires user verification and
// discoverable credentials. Usage: node test/browser/run.mjs [firefox] [brave]
import { readFileSync, existsSync, rmSync } from "node:fs";
import { join } from "node:path";
import assert from "node:assert/strict";
import { deploy, inChooser, line, main, pick, pin, start, until } from "./lib.mjs";

const test = (name) => deploy(name, async ({ home, env, bin, daemon, answers, open, browser }) => {
  const url = await line(start(join(bin, "rp"), [], { env }).stdout);
  const attempt = await open(url);
  const check = async (what, code, want) => {
    const got = await attempt(code);
    assert.deepEqual(got, want);
    console.log(`${name}: ok: ${what}`);
  };

  await check("platform authenticator reported", "PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()", true);
  answers(pin);
  await check("register, UV and discoverable required", "register()",
    { ok: true, instance: true, attachment: "platform", transports: ["internal"] });
  assert.match(readFileSync(join(home, "log"), "utf8"), /SETDESC Create a passkey for localhost%0AAccount: alice/);
  answers(pin);
  await check("passwordless login", "login()", { ok: true, uv: true, count: 1 });
  answers("wrong-pin", pin);
  // The refused attempt used a counter value too: it is chosen before the TPM signs.
  await check("login after one wrong PIN", "login()", { ok: true, uv: true, count: 3 });
  answers(pin);
  const again = await attempt("register()");
  assert.equal(again.exception, "InvalidStateError");
  console.log(`${name}: ok: excluded credential`);
  answers("CANCEL");
  assert.equal((await attempt("register()")).exception, "NotAllowedError");
  console.log(`${name}: ok: cancel with attachment "platform"`);
  // The browser's own WebAuthn refuses, each with its own error. It and the extension look for related origins at the RP ID:
  // a local name keeps that off the network.
  const beforeOther = daemon.log.length;
  const other = await attempt("navigator.credentials.get({publicKey: {challenge: new Uint8Array(32), rpId: 'other.localhost'}})");
  assert.match(other.exception, /^(SecurityError|NotAllowedError)$/);
  assert.doesNotMatch(daemon.log.slice(beforeOther), /method=/, "another site's RP ID reached the service");
  console.log(`${name}: ok: other site's RP ID refused`);

  // A page that talks to the bridge itself cannot choose its origin.
  const forged = await attempt(`new Promise((resolve) => {
    const id = "forged";
    addEventListener("message", (e) => e.data.signet === "response" && e.data.id === id && resolve(e.data.answer.error.name));
    postMessage({signet: "request", id, command: "get", origin: "https://other.localhost", options: {challenge: "AAAA", rpId: "other.localhost"}});
  })`);
  assert.equal(forged, "SecurityError");
  console.log(`${name}: ok: forged origin refused`);

  answers("HANG");
  const logged = daemon.log.length;
  const aborted = await attempt(`new Promise((resolve, reject) => {
    const c = new AbortController();
    setTimeout(() => c.abort(), 1500);
    post("/login/begin").then((o) => navigator.credentials.get({publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(o.publicKey), signal: c.signal})).then(resolve, reject);
  })`);
  assert.equal(aborted.exception, "AbortError");
  assert.ok(existsSync(join(home, "hanging")), "the dialog was not open");
  const pid = readFileSync(join(home, "hanging"), "utf8").trim();
  await until("the dialog to close", () => !existsSync(`/proc/${pid}`));
  assert.doesNotMatch(daemon.log.slice(logged), /method=GetAssertion/, "an aborted login reached the service");
  console.log(`${name}: ok: abort closes the dialog`);
  answers(pin);
  await check("login after abort", "login()", { ok: true, uv: true, count: 4 });

  // Wrappers such as LastPass's replay an old call next to the new one: the
  // newer request closes the older one's dialog and is the only one answered.
  answers("HANG", pin);
  rmSync(join(home, "hanging"));
  const replayed = daemon.log.length;
  const newest = await attempt(`(async () => {
    const stale = navigator.credentials.get({publicKey: {challenge: new Uint8Array(32)}}).then(() => "answered", (e) => e.name);
    await new Promise((r) => setTimeout(r, 1500));
    const fresh = await login();
    return { stale: await stale, ...fresh };
  })()`);
  assert.deepEqual(newest, { stale: "AbortError", ok: true, uv: true, count: 5 });
  assert.ok(existsSync(join(home, "hanging")), "the older dialog was not open");
  const stalePid = readFileSync(join(home, "hanging"), "utf8").trim();
  await until("the older dialog to close", () => !existsSync(`/proc/${stalePid}`));
  assert.equal(daemon.log.slice(replayed).match(/method=GetAssertion/g)?.length, 1);
  console.log(`${name}: ok: a newer request replaces an older one`);

  // A second account on the site: the extension's window asks which one, then the PIN.
  answers(pin);
  const bob = await attempt(`navigator.credentials.create({publicKey: {challenge: new Uint8Array(32), rp: {name: "Test"},
    user: {id: new Uint8Array([2]), name: "bob", displayName: "Bob Builder"}, pubKeyCredParams: [{type: "public-key", alg: -7}],
    authenticatorSelection: {residentKey: "required", userVerification: "required"}}}).then((c) => c.type)`);
  assert.equal(bob, "public-key");
  answers(pin);
  const dialogsBefore = readFileSync(join(home, "log"), "utf8").length;
  const chosen = attempt("login()");
  const shown = await browser.chooser(pick("Alice"));
  assert.deepEqual(shown, {
    site: "to sign in to Test (localhost)", accounts: [["A", "Alice", "alice"], ["BB", "Bob Builder", "bob"]],
    button: "Choose another method",
  });
  assert.deepEqual(await chosen, { ok: true, uv: true, count: 6 });
  const dialogs = readFileSync(join(home, "log"), "utf8").slice(dialogsBefore);
  assert.match(dialogs, /SETDESC Sign in to localhost%0AAccount: alice\n/);
  assert.doesNotMatch(dialogs, /bob|CONFIRM/);
  console.log(`${name}: ok: account chosen in the extension's window, then the PIN`);
  // Closing it is a cancel: as with pinentry, the request goes to the browser's own
  // WebAuthn, made to refuse at once. A close that is missed runs into the abort.
  answers(pin);
  const before = daemon.log.length;
  const restore = await browser.nativeRefuses();
  const closed = attempt(`new Promise((resolve, reject) => {
    const c = new AbortController();
    setTimeout(() => c.abort(), 3000);
    post("/login/begin").then((o) => navigator.credentials.get({publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(o.publicKey), signal: c.signal})).then(resolve, reject);
  })`);
  await browser.chooser(inChooser("window.close()"));
  assert.equal((await closed).exception, "NotAllowedError");
  await restore();
  assert.doesNotMatch(daemon.log.slice(before), /method=GetAssertion/, "a closed chooser reached the service");
  console.log(`${name}: ok: closing the chooser cancels`);

  // A first hint of "security-key" or "hybrid" goes to the browser's own WebAuthn,
  // which has no authenticator here; the request is aborted after a moment.
  for (const [what, call] of [
    ["create", "create({publicKey: {challenge: new Uint8Array(32), rp: {name: 'x'}, user: {id: new Uint8Array(1), name: 'bob', displayName: ''}, pubKeyCredParams: [{type: 'public-key', alg: -7}], hints: ['security-key']}, signal: c.signal})"],
    ["get", "get({publicKey: {challenge: new Uint8Array(32), hints: ['hybrid']}, signal: c.signal})"],
  ]) {
    const before = daemon.log.length;
    await attempt(`new Promise((resolve) => {
      const c = new AbortController();
      setTimeout(() => c.abort(), 1000);
      navigator.credentials.${call}.then(resolve, resolve);
    })`);
    assert.doesNotMatch(daemon.log.slice(before), /method=/, `a ${what} with a security-key or hybrid hint reached the service`);
    console.log(`${name}: ok: ${what} with a security-key or hybrid hint goes to the browser`);
  }
});

await main(test);
