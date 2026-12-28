// Next to a password manager that replaces navigator.credentials too, as LastPass does,
// Signet gets each request first and hands it on when the user cancels.
// Usage: node test/browser/manager.mjs [brave]; Firefox runs extensions in an order we do not control.
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";
import { deploy, line, main, otherExtensions, pin, start, until } from "./lib.mjs";

const dir = mkdtempSync(join(tmpdir(), "signet-manager-"));
process.on("exit", () => rmSync(dir, { recursive: true, force: true }));
writeFileSync(join(dir, "manifest.json"), JSON.stringify({
  manifest_version: 3, name: "Fake manager", version: "1",
  // A fixed key, so a fixed ID: eiebohoc..., before Signet's and near LastPass's hdokiejn...
  key: "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA1+xIhdRAvAG/fSYQraG+Mje/3zUef7FpAdQECoEec6hyCXwhzj18BBamMaSs1LV7j1xs4eAlOr33x1sqWGBFqDV2NyDpURqoBS3/KP0Kq49P6fD4qdKpAfBLAAhOgjH8TD1mV7IhcYVg171drdQ2nhe+mSU/rCGSl8iS8W3RWKaDshDEE7q0DQhJjjmO4tXToRGfATtuOPQgjL0T+4yAOWVvpfLM5OyNIBYltnW3FLU94c+AgS41L+IOtDqcgYF6saEm5fDqVbm+e8MhFS0TrvOfd/cD1NrUAVoo+TyCIhQg4trlKsvpnHQZsypYg7yOKw/PgRsjznndsoBA2HVVwwIDAQAB",
  content_scripts: [{ matches: ["http://localhost/*"], js: ["page.js"], run_at: "document_start", world: "MAIN" }],
}));
// It answers every request, and holds a conditional one until it is aborted, then answers null.
writeFileSync(join(dir, "page.js"), `
window.managerCalls = [];
navigator.credentials.create = async () => (managerCalls.push("create"), { from: "manager" });
navigator.credentials.get = (o) => new Promise((resolve) => {
  managerCalls.push(o.mediation ?? "get");
  if (o.mediation === "conditional") o.signal.addEventListener("abort", () => resolve(null));
  else resolve({ from: "manager" });
});`);
otherExtensions.push(dir);

await main((name) => name === "firefox" ? undefined : deploy(name, async ({ env, bin, answers, open, browser }) => {
  const ok = (what) => console.log(`${name}: ok: ${what}`);
  const page = await open(await line(start(join(bin, "rp"), [], { env }).stdout));
  const calls = () => page("managerCalls.splice(0)");
  const create = (attachment) => page(`navigator.credentials.create({publicKey: {challenge: new Uint8Array(32), rp: {name: "x"},
    user: {id: new Uint8Array([9]), name: "eve", displayName: ""}, pubKeyCredParams: [{type: "public-key", alg: -7}],
    authenticatorSelection: {authenticatorAttachment: ${JSON.stringify(attachment)}}}})`);

  answers(pin, pin);
  assert.equal((await page("register()")).ok, true);
  assert.equal((await page("login()")).ok, true);
  assert.deepEqual(await calls(), []);
  ok("Signet registers and signs in first");

  answers("CANCEL", "CANCEL", "CANCEL");
  assert.deepEqual(await page("navigator.credentials.get({publicKey: {challenge: new Uint8Array(32)}})"), { from: "manager" });
  assert.deepEqual(await create(undefined), { from: "manager" });
  assert.deepEqual(await create("platform"), { from: "manager" });
  assert.deepEqual(await calls(), ["get", "create", "create"]);
  ok("a cancel hands the request to the manager");

  await page(`(() => {
    window.control = new AbortController();
    window.outcome = null;
    navigator.credentials.get({mediation: "conditional", signal: control.signal, publicKey: {challenge: new Uint8Array(32)}})
      .then((c) => (outcome = c?.type ?? "null"), (e) => (outcome = e.name));
  })()`);
  await until("the badge", async () => (await browser.button()).badge === "1");
  assert.deepEqual(await calls(), ["conditional"]);
  ok("autofill is offered by both");
  answers(pin);
  assert.equal((await page("login()")).ok, true); // replaces the offer
  await page("control.abort()");
  await until("the abort", async () => (await page("outcome")) !== null);
  assert.equal(await page("outcome"), "AbortError");
  ok("an abort reaches the page as one");
}));
