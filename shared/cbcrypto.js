/* CleanByte app: locking module for client-held keys (2026-12-02).
   Browser and Node 22 run the same code (globalThis.crypto.subtle). No dependencies.
   The server must never see unlocked data: everything here runs on the person's own device. */
(function (root) {
  "use strict";
  var WORDS = (typeof module === "object" && module.exports) ? require("./wordlist.js") : root.CBWords;
  var subtle = function () { return globalThis.crypto.subtle; };
  var ROUNDS = 600000, MIN_PASS = 12, TE = new TextEncoder();

  function CBLockError(message) {
    var e = new Error(message || "Could not unlock this.");
    e.name = "CBLockError"; Object.setPrototypeOf(e, CBLockError.prototype); return e;
  }
  CBLockError.prototype = Object.create(Error.prototype);
  CBLockError.prototype.constructor = CBLockError;

  function randomBytes(n) { return globalThis.crypto.getRandomValues(new Uint8Array(n)); }
  function b64(bytes) {
    var s = ""; for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }
  function unb64(str) {
    var s = atob(str), out = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  }
  // Bytes only: never turn other input (a string, a number) into empty bytes, which would drop the aad binding.
  function u8(x, optional) {
    if (x === undefined && optional) return new Uint8Array(0);
    if (x instanceof Uint8Array) return x;
    if (x instanceof ArrayBuffer) return new Uint8Array(x);
    throw new TypeError("Expected bytes (Uint8Array or ArrayBuffer).");
  }

  async function passphraseKey(passphrase, salt) {
    if (typeof passphrase !== "string" || Array.from(passphrase).length < MIN_PASS)
      throw new Error("The passphrase needs at least " + MIN_PASS + " characters.");
    var saltBytes = u8(salt);
    if (saltBytes.length < 16) throw new Error("The salt needs at least 16 bytes.");
    var base = await subtle().importKey("raw", TE.encode(passphrase.normalize("NFKC")), "PBKDF2", false, ["deriveKey"]);
    return subtle().deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations: ROUNDS },
      base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }

  async function newKeyPair() {
    var kp = await subtle().generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    var jwk = await subtle().exportKey("jwk", kp.publicKey);
    return { publicJwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, privateKey: kp.privateKey };
  }
  async function exportPrivate(privateKey) { return new Uint8Array(await subtle().exportKey("pkcs8", privateKey)); }
  // extractable: true unless the caller never exports the key again (CASA 7b: then pass false). Scope and member keys
  // stay extractable: they are re-sealed (grant, rotate) and re-locked under a new passphrase or passkey.
  function importPrivate(bytes, extractable) {
    return subtle().importKey("pkcs8", u8(bytes), { name: "ECDH", namedCurve: "P-256" }, extractable !== false, ["deriveBits"]);
  }

  // Writer signatures (part 2, 2026-12-03): ECDSA P-256 with SHA-256; signatures are the 64-byte r|s form.
  async function newSigningPair() {
    var kp = await subtle().generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    var jwk = await subtle().exportKey("jwk", kp.publicKey);
    return { publicJwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, privateKey: kp.privateKey };
  }
  function importSigningPrivate(bytes, extractable) {
    return subtle().importKey("pkcs8", u8(bytes), { name: "ECDSA", namedCurve: "P-256" }, extractable !== false, ["sign"]);
  }
  async function sign(privateKey, bytes) {
    return new Uint8Array(await subtle().sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, u8(bytes)));
  }
  // Never throws: a bad key, a bad signature or bad input is simply "not verified".
  async function verify(publicJwk, bytes, sig) {
    try {
      if (!publicJwk || publicJwk.kty !== "EC" || publicJwk.crv !== "P-256") return false;
      var pub = await subtle().importKey("jwk", { kty: "EC", crv: "P-256", x: publicJwk.x, y: publicJwk.y },
        { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      var s = u8(sig);
      if (s.length !== 64) return false;
      return await subtle().verify({ name: "ECDSA", hash: "SHA-256" }, pub, s, u8(bytes));
    } catch (e) { return false; }
  }

  async function lock(key, bytes, aad) {
    var iv = randomBytes(12);
    var ct = await subtle().encrypt({ name: "AES-GCM", iv: iv, additionalData: u8(aad, true) }, key, u8(bytes));
    return { iv: iv, ct: new Uint8Array(ct) };
  }
  async function unlock(key, box, aad) {
    var ad = u8(aad, true), iv = u8(box.iv), ct = u8(box.ct);
    try {
      return new Uint8Array(await subtle().decrypt({ name: "AES-GCM", iv: iv, additionalData: ad }, key, ct));
    } catch (e) { throw new CBLockError("Could not unlock this."); }
  }

  /* Sealed boxes {epk, iv, ct} (CASA 7a, 2026-12-07). The format is told by epk itself, so every stored shape
     (scopes.sealed, item blob.k, scanner map envelope) and the server's shape checks stay as they are:
       v1: epk = the ephemeral public key, raw (65 bytes, first byte 0x04). HKDF info "CleanByte sealed box v1".
       v2: epk = 0x02 + the ephemeral public key raw (66 bytes). HKDF info "CleanByte sealed box v2" || ephemeral
           public key raw || recipient public key raw, so the key is bound to both public keys.
     Anything else is refused. seal() writes v2; {version: 1} writes v1 (only for readers that do not know v2 yet).
     openSealed() opens both; for v2 it needs the recipient's public key: opts.publicJwk, else it is read from the
     private key (extractable keys only). */
  var V1_INFO = TE.encode("CleanByte sealed box v1"), V2_INFO = TE.encode("CleanByte sealed box v2"), V2_TAG = 0x02;
  function concat() {
    var n = 0, i; for (i = 0; i < arguments.length; i++) n += arguments[i].length;
    var out = new Uint8Array(n), at = 0;
    for (i = 0; i < arguments.length; i++) { out.set(arguments[i], at); at += arguments[i].length; }
    return out;
  }
  async function sealKey(shared, info) {
    var hk = await subtle().importKey("raw", shared, "HKDF", false, ["deriveKey"]);
    return subtle().deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: info || V1_INFO },
      hk, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  async function rawPublic(publicJwk) {
    var pub = await subtle().importKey("jwk", { kty: "EC", crv: "P-256", x: publicJwk.x, y: publicJwk.y }, { name: "ECDH", namedCurve: "P-256" }, true, []);
    return new Uint8Array(await subtle().exportKey("raw", pub));
  }
  // Which format a stored epk is: {version, epk (the raw ephemeral key)}. Throws on anything else.
  function sealedFormat(epkBytes) {
    var e = u8(epkBytes);
    if (e.length === 65 && e[0] === 0x04) return { version: 1, epk: e };
    if (e.length === 66 && e[0] === V2_TAG && e[1] === 0x04) return { version: 2, epk: e.slice(1) };
    throw new CBLockError("Could not unlock this.");
  }
  async function seal(publicJwk, bytes, aad, opts) {
    var version = opts && opts.version === 1 ? 1 : 2;
    var pub = await subtle().importKey("jwk", publicJwk, { name: "ECDH", namedCurve: "P-256" }, false, []);
    // CASA 7b: the ephemeral private key is never exported (its public half always can be).
    var eph = await subtle().generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    var shared = await subtle().deriveBits({ name: "ECDH", public: pub }, eph.privateKey, 256);
    var epk = new Uint8Array(await subtle().exportKey("raw", eph.publicKey));
    if (version === 1) {
      var box1 = await lock(await sealKey(shared, V1_INFO), bytes, aad);
      return { epk: epk, iv: box1.iv, ct: box1.ct };
    }
    var info = concat(V2_INFO, epk, await rawPublic(publicJwk));
    var box = await lock(await sealKey(shared, info), bytes, aad);
    return { epk: concat(new Uint8Array([V2_TAG]), epk), iv: box.iv, ct: box.ct };
  }
  async function openSealed(privateKey, sealed, aad, opts) {
    try {
      var f = sealedFormat(sealed.epk), info = V1_INFO;
      if (f.version === 2) {
        var mine = opts && opts.publicJwk;
        if (!mine) { var j = await subtle().exportKey("jwk", privateKey); mine = { x: j.x, y: j.y }; }
        info = concat(V2_INFO, f.epk, await rawPublic(mine));
      }
      var pub = await subtle().importKey("raw", f.epk, { name: "ECDH", namedCurve: "P-256" }, false, []);
      var shared = await subtle().deriveBits({ name: "ECDH", public: pub }, privateKey, 256);
      return await unlock(await sealKey(shared, info), { iv: sealed.iv, ct: sealed.ct }, aad);
    } catch (e) { throw new CBLockError("Could not unlock this."); }
  }

  // BIP39: 256 bits + 8-bit checksum (first byte of SHA-256) = 264 bits = 24 words of 11 bits.
  // Async because SHA-256 comes from subtle.digest.
  async function sha256(bytes) { return new Uint8Array(await subtle().digest("SHA-256", bytes)); }
  async function recoveryWords(bytes32) {
    var b = u8(bytes32);
    if (b.length !== 32) throw new Error("The recovery key needs 32 bytes.");
    var all = new Uint8Array(33); all.set(b); all[32] = (await sha256(b))[0];
    var words = [], acc = 0, bits = 0;
    for (var i = 0; i < all.length; i++) {
      acc = (acc << 8) | all[i]; bits += 8;
      while (bits >= 11) { bits -= 11; words.push(WORDS[(acc >> bits) & 2047]); acc &= (1 << bits) - 1; }
    }
    return words;
  }
  async function wordsToBytes(words) {
    if (!Array.isArray(words) || words.length !== 24) throw new Error("The recovery key has 24 words.");
    var all = new Uint8Array(33), acc = 0, bits = 0, n = 0;
    for (var i = 0; i < 24; i++) {
      var idx = WORDS.indexOf(String(words[i]).trim().toLowerCase());
      if (idx < 0) throw new Error("Word " + (i + 1) + " is not in the list.");
      acc = (acc << 11) | idx; bits += 11;
      while (bits >= 8) { bits -= 8; all[n++] = (acc >> bits) & 255; acc &= (1 << bits) - 1; }
    }
    var key = all.slice(0, 32);
    if ((await sha256(key))[0] !== all[32]) throw new Error("The recovery words do not match. Check each word.");
    return key;
  }

  var B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  async function fingerprint(publicJwk) {
    var canon = JSON.stringify({ crv: publicJwk.crv, kty: publicJwk.kty, x: publicJwk.x, y: publicJwk.y });
    var h = (await sha256(TE.encode(canon))).slice(0, 10), out = "", acc = 0, bits = 0;
    for (var i = 0; i < h.length; i++) {
      acc = (acc << 8) | h[i]; bits += 8;
      while (bits >= 5) { bits -= 5; out += B32[(acc >> bits) & 31]; acc &= (1 << bits) - 1; }
    }
    return out.match(/.{4}/g).join(" ");
  }

  var api = { randomBytes: randomBytes, b64: b64, unb64: unb64, passphraseKey: passphraseKey, newKeyPair: newKeyPair,
    exportPrivate: exportPrivate, importPrivate: importPrivate, lock: lock, unlock: unlock, seal: seal, openSealed: openSealed,
    recoveryWords: recoveryWords, wordsToBytes: wordsToBytes, fingerprint: fingerprint, CBLockError: CBLockError,
    newSigningPair: newSigningPair, importSigningPrivate: importSigningPrivate, sign: sign, verify: verify,
    sealedFormat: sealedFormat };
  if (typeof module === "object" && module.exports) module.exports = api; else root.CBCrypto = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
