// After the user clicks through a certificate warning, the extension must not
// offer passkeys: the browser's own WebAuthn refuses such pages too. On a trusted
// site it must, also when the site refuses to be loaded by others.
// Usage: node test/browser/cert.mjs [firefox] [brave]
import https from "node:https";
import { X509Certificate, createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";
import { deploy, main, pin, trustedKeys } from "./lib.mjs";

const dir = mkdtempSync(join(tmpdir(), "signet-cert-"));
// Serves a page with a new self-signed certificate.
async function serve(name, headers = {}) {
  const [key, cert] = [join(dir, `${name}.key`), join(dir, `${name}.cert`)];
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
    "-addext", "subjectAltName=DNS:localhost", "-keyout", key, "-out", cert], { stdio: "ignore" });
  const server = https.createServer({ key: readFileSync(key), cert: readFileSync(cert) }, (_, res) => {
    res.writeHead(200, { "Content-Type": "text/html", ...headers });
    res.end("<!doctype html><title>self-signed</title>");
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { url: `https://localhost:${server.address().port}/`, cert: readFileSync(cert) };
}
const { url } = await serve("untrusted");
const trusted = await serve("trusted", { "Cross-Origin-Resource-Policy": "same-origin" });
trustedKeys.push(createHash("sha256").update(new X509Certificate(trusted.cert).publicKey.export({ type: "spki", format: "der" })).digest("base64"));
process.on("exit", () => rmSync(dir, { recursive: true, force: true }));

const create = `navigator.credentials.create({publicKey: {rp: {name: "x"}, user: {id: new Uint8Array(4), name: "a", displayName: "a"},
  challenge: new Uint8Array(32), pubKeyCredParams: [{type: "public-key", alg: -7}],
  authenticatorSelection: {authenticatorAttachment: "platform", residentKey: "required"}}})`;

await main((name) => deploy(name, async ({ home, answers, open, browser }) => {
  answers(pin, pin);
  await browser.clickThrough(url);
  const run = await open(url); // reloads; the exception stays for the session
  assert.equal(await run("isSecureContext"), true, "the page should count as secure after the click-through");
  const result = await run(create);
  assert.equal(result.exception, "NotAllowedError", JSON.stringify(result));
  assert.match(result.message, /not trusted/);
  const dialogs = existsSync(join(home, "log")) ? readFileSync(join(home, "log"), "utf8") : "";
  assert.ok(!dialogs.includes("Create a passkey"), "a PIN dialog was shown for a page with a bad certificate");
  console.log(`${name}: ok: no passkeys after clicking through a certificate warning`);

  if (name === "firefox") return; // reads the certificate state of the page itself, and has no such flag
  answers(pin);
  const page = await open(trusted.url);
  assert.equal(await page(`${create}.then((c) => c.type)`), "public-key");
  console.log(`${name}: ok: passkeys on a trusted site with Cross-Origin-Resource-Policy`);
}));
// The servers serve every browser in turn; main() exits the process at the end, which closes it.
