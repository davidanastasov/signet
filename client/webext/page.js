// Runs in the page. Replaces navigator.credentials.create/get for passkeys and
// hands everything else to the browser. Nothing here is trusted: the page can
// change it or imitate it. The background script takes the origin from the
// browser, and the native host checks the RP ID against it.
(() => {
  if (!window.PublicKeyCredential || !navigator.credentials || window.top !== window) return;

  const nativeCreate = navigator.credentials.create.bind(navigator.credentials);
  const nativeGet = navigator.credentials.get.bind(navigator.credentials);

  const encode = (source) => {
    const bytes = ArrayBuffer.isView(source)
      ? new Uint8Array(source.buffer, source.byteOffset, source.byteLength)
      : new Uint8Array(source);
    let s = "";
    for (const b of bytes) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const decode = (text) =>
    Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0)).buffer;

  // --- talking to the extension ---

  const waiting = new Map();
  window.addEventListener("message", (event) => {
    if (event.source !== window || event.data?.signet !== "response") return;
    const done = waiting.get(event.data.id);
    waiting.delete(event.data.id);
    done?.(event.data.answer);
  });

  // The ceremony that may show a dialog: a newer one cancels it. Wrappers such as
  // LastPass's replay old calls together with the new one, oldest first.
  let current;

  function ask(command, options, signal) {
    return new Promise((resolve, reject) => {
      const id = crypto.randomUUID();
      const post = (type, extra) => window.postMessage({ signet: type, id, ...extra }, window.origin);
      const stop = (reason) => {
        signal?.removeEventListener("abort", abort);
        if (current === stop) current = undefined;
        waiting.delete(id);
        post("cancel");
        reject(reason);
      };
      const abort = () => stop(signal.reason ?? new DOMException("The operation was aborted.", "AbortError"));
      if (signal?.aborted) return abort();
      signal?.addEventListener("abort", abort, { once: true });
      if (command !== "info") {
        current?.(new DOMException("A newer request replaced this one.", "AbortError"));
        current = stop;
      }
      waiting.set(id, (answer) => {
        signal?.removeEventListener("abort", abort);
        if (current === stop) current = undefined;
        resolve(answer);
      });
      post("request", { command, options });
    });
  }

  function toException(error) {
    return error.name === "TypeError" ? new TypeError(error.message) : new DOMException(error.message, error.name);
  }

  // --- WebAuthn objects ---

  const descriptors = (list) => (list ?? []).map((d) => ({ type: d.type, id: encode(d.id) }));

  function createOptions(o) {
    return {
      rp: { id: o.rp?.id, name: o.rp?.name ?? "" },
      user: { id: encode(o.user.id), name: o.user.name ?? "", displayName: o.user.displayName ?? "" },
      challenge: encode(o.challenge),
      pubKeyCredParams: (o.pubKeyCredParams ?? []).map((p) => ({ type: p.type, alg: p.alg })),
      excludeCredentials: descriptors(o.excludeCredentials),
      authenticatorSelection: {
        residentKey: o.authenticatorSelection?.residentKey ?? "",
        requireResidentKey: Boolean(o.authenticatorSelection?.requireResidentKey),
      },
      extensions: { credProps: Boolean(o.extensions?.credProps) },
    };
  }

  function getOptions(o) {
    return { rpId: o.rpId ?? "", challenge: encode(o.challenge), allowCredentials: descriptors(o.allowCredentials) };
  }

  // Own properties hide the getters of the prototype, which would throw because
  // the browser did not make this object. Methods can be replaced, as on a real
  // one: GitHub's library assigns its own toJSON.
  function define(prototype, properties) {
    const object = Object.create(prototype);
    for (const [name, value] of Object.entries(properties)) {
      const method = typeof value === "function";
      Object.defineProperty(object, name, { value, enumerable: !method, writable: method, configurable: method });
    }
    return object;
  }

  function toCredential(json) {
    const r = json.response;
    const response = r.attestationObject
      ? define(AuthenticatorAttestationResponse.prototype, {
          clientDataJSON: decode(r.clientDataJSON),
          attestationObject: decode(r.attestationObject),
          getAuthenticatorData: () => decode(r.authenticatorData),
          getPublicKey: () => decode(r.publicKey),
          getPublicKeyAlgorithm: () => r.publicKeyAlgorithm,
          getTransports: () => [...r.transports],
        })
      : define(AuthenticatorAssertionResponse.prototype, {
          clientDataJSON: decode(r.clientDataJSON),
          authenticatorData: decode(r.authenticatorData),
          signature: decode(r.signature),
          userHandle: r.userHandle ? decode(r.userHandle) : null,
        });
    return define(PublicKeyCredential.prototype, {
      id: json.id,
      rawId: decode(json.rawId),
      type: json.type,
      authenticatorAttachment: json.authenticatorAttachment,
      response,
      getClientExtensionResults: () => structuredClone(json.clientExtensionResults),
      toJSON: () => structuredClone(json),
    });
  }

  // --- the replaced functions ---

  async function run(command, options, serialize, native, platformOnly) {
    let message;
    try {
      message = serialize(options.publicKey);
    } catch {
      return native(options); // let the browser report what is wrong
    }
    const answer = await ask(command, message, options.signal);
    if (answer.result) return toCredential(answer.result);
    if (answer.error.fallback && !platformOnly) return native(options);
    throw toException(answer.error);
  }

  // A first hint of "security-key" or "hybrid" means the site expects the
  // browser's security key or phone dialog. Hints are advice; an explicit
  // authenticatorAttachment of "platform" still wins.
  const prefersOther = (o) => ["security-key", "hybrid"].includes(o?.publicKey?.hints?.[0]);

  navigator.credentials.create = function create(options) {
    const wanted = options?.publicKey?.authenticatorSelection?.authenticatorAttachment;
    const other = wanted === "cross-platform" || (wanted !== "platform" && prefersOther(options));
    if (!options?.publicKey || options.mediation === "conditional" || other) {
      return nativeCreate(options);
    }
    return run("create", options, createOptions, nativeCreate, wanted === "platform");
  };

  navigator.credentials.get = function get(options) {
    // Conditional requests ask for autofill, which an extension cannot offer.
    if (!options?.publicKey || options.mediation === "conditional" || prefersOther(options)) return nativeGet(options);
    return run("get", options, getOptions, nativeGet, false);
  };

  const nativeAvailable = PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable?.bind(PublicKeyCredential);
  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => {
    const answer = await ask("info", {});
    return Boolean(answer.result?.pinSet) || Boolean(await nativeAvailable?.());
  };

  const nativeCapabilities = PublicKeyCredential.getClientCapabilities?.bind(PublicKeyCredential);
  if (nativeCapabilities) {
    PublicKeyCredential.getClientCapabilities = async () => {
      const ours = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
      const c = { ...(await nativeCapabilities()) };
      c.userVerifyingPlatformAuthenticator = ours;
      c.passkeyPlatformAuthenticator ||= ours;
      return c;
    };
  }
})();
