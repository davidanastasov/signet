// A page that asks for autofill (conditional mediation) gets a passkey through the
// extension's toolbar button, and learns nothing before the user clicks it.
// Usage: node test/browser/autofill.mjs [firefox] [brave]
import { existsSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import assert from "node:assert/strict";
import { deploy, inChooser, line, main, pick, pin, sleep, start, until } from "./lib.mjs";

await main((name) => deploy(name, async ({ home, env, bin, daemon, answers, open, browser }) => {
  const ok = (what) => console.log(`${name}: ok: ${what}`);
  const url = await line(start(join(bin, "rp"), [], { env }).stdout);
  const page = await open(url);
  const dialogs = () => (existsSync(join(home, "log")) ? readFileSync(join(home, "log"), "utf8").match(/GETPIN/g)?.length ?? 0 : 0);
  const idle = { badge: "", title: "Signet", enabled: false };
  const offer = { badge: "1", title: "Sign in to localhost with a passkey", enabled: true };
  const shows = async (want) => {
    let got;
    await until(`the button to show ${JSON.stringify(want)}`, async () => JSON.stringify(got = await browser.button()) === JSON.stringify(want))
      .catch((e) => { throw new Error(`${e.message}, not ${JSON.stringify(got)}`); });
  };
  // Starts a conditional sign-in, as a login page does when it loads. window.outcome is set when it ends.
  const begin = () => page(`(async () => {
    window.outcome = null;
    window.control = new AbortController();
    const o = await post("/login/begin");
    navigator.credentials.get({ mediation: "conditional", signal: control.signal, publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(o.publicKey) })
      .then((c) => post("/login/finish", c.toJSON())).then((r) => (outcome = r), (e) => (outcome = { exception: e.name }));
  })()`);
  const outcome = () => page("outcome");
  const ends = async (want) => {
    await until("the sign-in to end", async () => (await outcome()) !== null);
    assert.deepEqual(await outcome(), want);
  };

  const before = daemon.log.length;
  await begin();
  await until("the lookup", () => /method=FindCredentials/.test(daemon.log.slice(before)));
  await sleep(500);
  assert.deepEqual(await browser.button(), idle);
  assert.equal(await outcome(), null);
  ok("without a passkey: no offer, and the page is not told");
  await page("control.abort()");
  await ends({ exception: "AbortError" });

  answers(pin);
  assert.equal((await page("register()")).ok, true);
  const shown = dialogs();
  await begin();
  await shows(offer);
  assert.equal(await outcome(), null);
  assert.equal(dialogs(), shown, "a dialog was shown before the click");
  await browser.button(true);
  const panel = await browser.chooser(inChooser("window.close()"));
  assert.equal(panel.site, "to sign in to Test (localhost)");
  assert.deepEqual(panel.accounts, [["A", "Alice", "alice"]]);
  await sleep(500); // until it has closed: the offer stays all the while
  await shows(offer);
  assert.equal(dialogs(), shown);
  ok("closing the panel leaves the offer");
  answers("CANCEL", pin);
  await browser.button(true);
  await browser.chooser(pick("Alice"));
  await until("the dialog", () => dialogs() === shown + 1);
  await shows(offer);
  assert.equal(await outcome(), null);
  ok("a cancelled dialog leaves the offer");
  await sleep(500);
  answers("HANG", pin);
  await browser.button(true);
  await browser.chooser(pick("Alice"));
  await until("the dialog", () => existsSync(join(home, "hanging")));
  const pid = readFileSync(join(home, "hanging"), "utf8").trim();
  await sleep(500);
  await shows(offer);
  ok("the offer stays while the PIN dialog is open");
  await browser.button(true);
  await browser.chooser(pick("Alice"));
  await ends({ ok: true, uv: true, count: 1 });
  assert.ok(!existsSync(`/proc/${pid}`), "the replaced dialog is still open");
  await shows(idle);
  ok("a new pick replaces the dialog and signs in, with the PIN");

  await begin();
  await shows(offer);
  await page("control.abort()");
  await ends({ exception: "AbortError" });
  await shows(idle);
  ok("an abort withdraws the offer");

  await begin();
  await shows(offer);
  await browser.button(true);
  await browser.chooser(inChooser("")); // open, with the account shown
  await page("control.abort()");
  await ends({ exception: "AbortError" });
  await shows(idle);
  ok("an abort with the panel open ends it");

  answers("HANG", pin);
  rmSync(join(home, "hanging"));
  await page("void login().then((r) => (window.button = r), (e) => (window.button = e.name))");
  await until("the dialog", () => existsSync(join(home, "hanging")));
  const first = readFileSync(join(home, "hanging"), "utf8").trim();
  await begin();
  await shows(offer);
  await browser.button(true);
  await browser.chooser(pick("Alice"));
  await until("the first dialog to close", () => !existsSync(`/proc/${first}`));
  await until("the sign-in to end", async () => (await outcome()) !== null);
  assert.equal((await outcome()).ok, true);
  assert.equal(await page("window.button"), "AbortError");
  ok("a pick closes the dialog of the page's passkey button");

  if (name === "firefox") { // Brave loads the page again
    await begin();
    await shows(offer);
    await open(url + "/other");
    await shows(idle);
    answers(pin);
    await browser.evaluate("(async () => { setTimeout(() => history.back()); return ''; })()");
    await shows(offer);
    await browser.button(true);
    await browser.chooser(pick("Alice"));
    await until("the sign-in to end", async () => (await outcome()) !== null);
    assert.equal((await outcome()).ok, true);
    ok("the offer is back after going back to the page");
  }

  await begin();
  await shows(offer);
  await page("control.abort()");
  answers(pin);
  assert.equal((await page("login()")).ok, true);
  await shows(idle);
  ok("a passkey button on the page still works");

  answers(pin);
  await page(`navigator.credentials.create({publicKey: {challenge: new Uint8Array(32), rp: {name: "Test"},
    user: {id: new Uint8Array([2]), name: "bob", displayName: ""}, pubKeyCredParams: [{type: "public-key", alg: -7}],
    authenticatorSelection: {residentKey: "required"}}}).then((c) => c.type)`);
  await begin();
  await shows({ ...offer, badge: "2" });
  ok("the badge counts the accounts");
  await open(url + "/other");
  await shows(idle);
  ok("leaving the page withdraws the offer");
}));
