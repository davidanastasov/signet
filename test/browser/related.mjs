// A site may use another site's RP ID if that one's list of related origins names
// it (WebAuthn Level 3, 5.11). Everything else goes to the browser's own WebAuthn.
// Usage: node test/browser/related.mjs [firefox] [brave]
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { X509Certificate, createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";
import { deploy, main, network, pick, pin, sleep, trustedKeys, until } from "./lib.mjs";

const dir = mkdtempSync(join(tmpdir(), "signet-related-"));
process.on("exit", () => rmSync(dir, { recursive: true, force: true }));
const file = (name) => join(dir, name);
const openssl = (...args) => execFileSync("openssl", args, { stdio: "ignore" });

// The sites. The list is always the same; what differs is how it is served.
const list = JSON.stringify({ origins: ["https://other.test", "https://page.test"] });
const json = { "Content-Type": "application/json; charset=utf-8" };
const lists = {
  "rp.test": [200, json, list],
  "missing.test": [404, json, list],
  "html.test": [200, { "Content-Type": "text/html" }, list],
  "huge.test": [200, json, list + " ".repeat(300 * 1024)],
  "redirect.test": [302, { Location: "https://rp.test/.well-known/webauthn" }, ""],
  "untrusted.test": [200, json, list],
};
const trustedNames = ["page.test", "unlisted.test", ...Object.keys(lists).filter((n) => n !== "untrusted.test")];

let fetched = []; // requests for a list
function serve(key, cert) {
  const server = https.createServer({ key: readFileSync(key), cert: readFileSync(cert) }, (req, res) => {
    if (req.url === "/.well-known/webauthn") {
      fetched.push({ host: req.headers.host, cookie: req.headers.cookie, referer: req.headers.referer });
      const [status, headers, body] = lists[req.headers.host] ?? [404, {}, ""];
      res.writeHead(status, headers);
      return res.end(body);
    }
    res.writeHead(200, { "Content-Type": "text/html", "Set-Cookie": "who=me; Secure; SameSite=None" });
    res.end("<!doctype html><title>test</title>");
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));
}

// A throwaway authority signs the trusted sites; the other certificate is self-signed.
openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=Signet test CA",
  "-addext", "keyUsage=critical,keyCertSign", "-keyout", file("ca.key"), "-out", file("ca.cert"));
openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=page.test", "-keyout", file("site.key"), "-out", file("site.csr"));
writeFileSync(file("site.ext"), `subjectAltName=${trustedNames.map((n) => `DNS:${n}`)}\nbasicConstraints=CA:FALSE\n`);
openssl("x509", "-req", "-in", file("site.csr"), "-CA", file("ca.cert"), "-CAkey", file("ca.key"), "-CAcreateserial", "-days", "1",
  "-extfile", file("site.ext"), "-out", file("site.cert"));
openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=untrusted.test",
  "-addext", "subjectAltName=DNS:untrusted.test", "-keyout", file("bad.key"), "-out", file("bad.cert"));
network.authority = file("ca.cert"); // Firefox
trustedKeys.push(createHash("sha256").update(new X509Certificate(readFileSync(file("site.cert"))).publicKey.export({ type: "spki", format: "der" })).digest("base64")); // Brave

// The browsers reach the sites, on port 443 as far as they know, through this proxy, and nothing else.
const trustedPort = await serve(file("site.key"), file("site.cert"));
const untrustedPort = await serve(file("bad.key"), file("bad.cert"));
const proxy = http.createServer((_, res) => res.writeHead(502).end());
proxy.on("connect", (req, client) => {
  client.on("error", () => {});
  const host = req.url.replace(/:443$/, "");
  const port = trustedNames.includes(host) ? trustedPort : host === "untrusted.test" ? untrustedPort : undefined;
  if (!port) return client.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
  const server = net.connect(port, "127.0.0.1", () => {
    client.write("HTTP/1.1 200 OK\r\n\r\n");
    server.pipe(client).pipe(server);
  });
  server.on("error", () => client.destroy());
});
await new Promise((resolve) => proxy.listen(0, "127.0.0.1", resolve));
network.proxyPort = proxy.address().port;

const create = (rpId) => `navigator.credentials.create({publicKey: {rp: {id: "${rpId}", name: "x"}, user: {id: new Uint8Array(4), name: "alice", displayName: ""},
  challenge: new Uint8Array(32), pubKeyCredParams: [{type: "public-key", alg: -7}],
  authenticatorSelection: {authenticatorAttachment: "platform", residentKey: "required"}}})
  .then((c) => JSON.parse(new TextDecoder().decode(c.response.clientDataJSON)).origin)`;
const get = (rpId) => `navigator.credentials.get({publicKey: {rpId: "${rpId}", challenge: new Uint8Array(32)}})
  .then((c) => JSON.parse(new TextDecoder().decode(c.response.clientDataJSON)).origin)`;
// As a login page does when it loads. window.outcome is set when it ends.
const autofill = (rpId) => `(window.outcome = null, void navigator.credentials.get({mediation: "conditional", publicKey: {rpId: "${rpId}", challenge: new Uint8Array(32)}})
  .then((c) => (outcome = c.type), (e) => (outcome = e.name)))`;

await main((name) => deploy(name, async ({ home, env, bin, daemon, answers, open, browser }) => {
  const ok = (what) => console.log(`${name}: ok: ${what}`);
  await browser.clickThrough("https://untrusted.test/"); // the exception stays for the session
  await open("https://rp.test/"); // sets a cookie, which the request for the list must not send
  fetched = [];

  let page = await open("https://page.test/");
  answers(pin, pin);
  assert.equal(await page(create("rp.test")), "https://page.test");
  assert.equal(await page(get("rp.test")), "https://page.test");
  const dialogs = () => readFileSync(join(home, "log"), "utf8");
  assert.match(dialogs(), /SETDESC Create a passkey for rp\.test%0ARequested by page\.test%0AAccount: alice\n/);
  assert.match(dialogs(), /SETDESC Sign in to rp\.test%0ARequested by page\.test%0AAccount: alice\n/);
  assert.deepEqual(fetched, Array(2).fill({ host: "rp.test", cookie: undefined, referer: undefined }));
  ok("a listed origin registers and signs in, and the list is fetched without cookies or referrer");
  assert.equal((await page("PublicKeyCredential.getClientCapabilities()")).relatedOrigins, true);
  ok("related origins reported");

  const ends = async (want) => {
    await until("the autofill request to end", async () => (await page("outcome")) !== null);
    assert.equal(await page("outcome"), want);
  };
  answers(pin);
  await page(autofill("rp.test"));
  await until("the offer", async () => (await browser.button()).badge === "1");
  await browser.button(true);
  await browser.chooser(pick("alice"));
  await ends("public-key");
  ok("a listed origin signs in through autofill");

  // With a face there is no PIN dialog to name both sites: the window does it. The new passkey replaces the first one.
  answers(pin);
  execFileSync(join(bin, "signet"), ["convenience", "on"], { env });
  const requester = `(() => {
    const line = document.getElementById("requester");
    if (line.hidden || (document.getElementById("checking").hidden && !document.querySelector(".card"))) return null;
    const shown = { line: line.textContent, height: outerHeight, fits: document.documentElement.scrollHeight <= innerHeight };
    CLICK
    return JSON.stringify(shown);
  })()`;
  answers(pin);
  const creating = page(create("rp.test"));
  assert.equal((await browser.chooser(requester.replace("CLICK", 'setTimeout(() => document.querySelector(".card").click(), 50);'))).line, "Requested by page.test");
  assert.equal(await creating, "https://page.test");
  const pins = dialogs().length;
  const signing = page(get("rp.test"));
  assert.deepEqual(await browser.chooser(requester.replace("CLICK", "")), { line: "Requested by page.test", height: 516, fits: true });
  assert.equal(await signing, "https://page.test");
  assert.equal(dialogs().length, pins, "a PIN dialog was shown");
  await sleep(1500); // the checkmark
  ok("a listed origin signs in with a face, and the window names both sites");

  // Attachment "platform" keeps a refused request from the browser's own WebAuthn, so the error is the host's.
  const refused = async (what, rpId) => {
    const [log, shown] = [daemon.log.length, dialogs().length];
    fetched = [];
    const result = await page(create(rpId));
    assert.equal(result.exception, "SecurityError", `${what}: ${JSON.stringify(result)}`);
    assert.doesNotMatch(daemon.log.slice(log), /method=/, `${what}: the request reached the service`);
    assert.equal(dialogs().length, shown, `${what}: a dialog was shown`);
    ok(`${what} refused`);
  };
  for (const rpId of ["missing.test", "html.test", "huge.test", "redirect.test"]) {
    await refused(rpId, rpId);
    assert.deepEqual(fetched.map((f) => f.host), [rpId]);
  }
  await refused("list behind a clicked-through certificate", "untrusted.test");
  page = await open("https://unlisted.test/");
  await refused("unlisted origin", "rp.test");
  assert.deepEqual(fetched.map((f) => f.host), ["rp.test"]);
  await page(autofill("rp.test"));
  await ends("SecurityError");
  ok("autofill of an unlisted origin refused");
}));
