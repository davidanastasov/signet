// Register and log in on a local site that requires user verification and
// discoverable credentials. Usage: node test/browser/run.mjs [firefox] [brave]
import { execFileSync } from "node:child_process";
import { readFileSync, existsSync, rmSync } from "node:fs";
import { join } from "node:path";
import assert from "node:assert/strict";
import { deploy, inChooser, line, main, pick, pin, sleep, start, until, whileChecking } from "./lib.mjs";

const test = (name) => deploy(name, async ({ home, env, bin, daemon, answers, open, browser, face }) => {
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
    button: "Choose another method", height: 430,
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

  // Convenience: the new passkey's kind is chosen in the window, then the PIN.
  const signet = (...args) => execFileSync(join(bin, "signet"), args, { env, encoding: "utf8" });
  const dialogCount = () => readFileSync(join(home, "log"), "utf8").split("GETPIN").length - 1;
  answers(pin);
  signet("convenience", "on");
  const create = (id, user) => `navigator.credentials.create({publicKey: {challenge: new Uint8Array(32), rp: {name: "Test"},
    user: {id: new Uint8Array([${id}]), name: "${user}", displayName: ""}, pubKeyCredParams: [{type: "public-key", alg: -7}],
    authenticatorSelection: {residentKey: "required", userVerification: "required"}}}).then((c) => c.type)`;
  answers(pin);
  const creating = attempt(create(3, "carol"));
  const kinds = await browser.chooser(pick("PIN or face"));
  assert.deepEqual(kinds.accounts.map(([title]) => title), ["PIN or face", "PIN only"]);
  assert.equal(kinds.site, "with the new passkey of carol for Test (localhost)");
  assert.equal(await creating, "public-key");
  assert.match(signet("passkey", "list"), /carol +PIN or face/);
  console.log(`${name}: ok: the kind of a new passkey is chosen in the window`);

  // Several accounts: a click on one starts its method.
  const get = `navigator.credentials.get({publicKey: {challenge: new Uint8Array(32)}}).then((c) => new Uint8Array(c.response.userHandle)[0])`;
  const byName = (n) => `[...document.querySelectorAll(".card")].find((c) => c.querySelector(".name").textContent === "${n}")`;
  answers(pin);
  let signing = attempt(get);
  await browser.chooser(pick("Alice"));
  assert.equal(await signing, "user-1".charCodeAt(0));
  assert.equal(face.checks, 0);
  console.log(`${name}: ok: a click on a PIN-only account opens the PIN dialog`);

  // Back from the camera: it stops, the list is as before, and another account can sign in.
  face.result = "hang";
  answers(pin);
  signing = attempt(get);
  await browser.chooser(pick("carol"));
  await until("the check", () => face.checks === 1);
  await browser.chooser(whileChecking(`document.getElementById("back").click()`));
  await until("the camera to stop", () => face.cancelled === 1);
  await sleep(300); // for the window to resize
  const restored = await browser.chooser(pick("Alice"));
  assert.equal(restored.site, "to sign in to Test (localhost)");
  assert.equal(restored.height, 508);
  assert.equal(await signing, "user-1".charCodeAt(0));
  face.result = "ok";
  face.checks = face.cancelled = 0;
  console.log(`${name}: ok: back from the camera to the accounts`);

  // The site has its answer; the window shows a checkmark for a moment, then closes.
  const verified = async () => {
    const shown = await browser.chooser(whileChecking().replace('document.getElementById("checking").hidden', '!document.querySelector("#checking.verified")'));
    assert.deepEqual(shown, { title: "Sign in", status: "Verified", cards: 1, height: 476 });
    await sleep(1500);
  };
  let pins = dialogCount();
  signing = attempt(get);
  const three = await browser.chooser(inChooser(`
    if (document.querySelectorAll(".card .face-icon").length !== 1) return;
    ${byName("carol")}.click();`));
  assert.equal(three.height, 508, "an account with face changed the height of the list");
  assert.equal((await browser.chooser(whileChecking())).status, "Look at the camera");
  assert.equal(await signing, 3);
  await verified();
  assert.equal(dialogCount(), pins, "a PIN dialog was shown");
  assert.equal(face.checks, 1);
  console.log(`${name}: ok: a click on an account with face starts the camera on the single-account screen, no PIN`);

  // One account: the camera starts at once.
  const list = signet("passkey", "list").trim().split("\n").slice(1).map((l) => l.trim().split(/ {2,}/));
  for (const [, , account, , id] of list.filter((l) => l[2] !== "carol")) {
    answers(pin);
    signet("passkey", "delete", id);
    console.log(`${name}: deleted ${account}`);
  }
  pins = dialogCount();
  signing = attempt(get);
  assert.equal((await browser.chooser(whileChecking())).status, "Look at the camera");
  assert.equal(await signing, 3);
  await verified();
  assert.equal(dialogCount(), pins);
  console.log(`${name}: ok: one account, face at once`);

  face.result = "no";
  answers(pin);
  assert.equal(await attempt(get), 3);
  assert.equal(dialogCount(), ++pins);
  console.log(`${name}: ok: a failed face opens the PIN dialog`);

  face.result = "hang";
  answers(pin);
  signing = attempt(get);
  await until("the check", () => face.checks === 4);
  await browser.chooser(whileChecking(`document.getElementById("use-pin").click()`));
  assert.equal(await signing, 3);
  assert.equal(dialogCount(), ++pins);
  await until("the camera to stop", () => face.cancelled === 1);
  console.log(`${name}: ok: "Use PIN" stops the camera`);

  answers(pin);
  signet("convenience", "off"); // also empties the keyring entry
  face.result = "ok";
  answers(pin);
  assert.equal(await attempt(get), 3);
  assert.equal(face.checks, 4, "a check ran while convenience was off");
  console.log(`${name}: ok: off again, the same passkey takes the PIN`);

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
