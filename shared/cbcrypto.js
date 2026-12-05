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
  function importPrivate(bytes) {
    return subtle().importKey("pkcs8", u8(bytes), { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  }

  // Writer signatures (part 2, 2026-12-03): ECDSA P-256 with SHA-256; signatures are the 64-byte r|s form.
  async function newSigningPair() {
    var kp = await subtle().generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    var jwk = await subtle().exportKey("jwk", kp.publicKey);
    return { publicJwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, privateKey: kp.privateKey };
  }
  function importSigningPrivate(bytes) {
    return subtle().importKey("pkcs8", u8(bytes), { name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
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

  async function sealKey(shared) {
    var hk = await subtle().importKey("raw", shared, "HKDF", false, ["deriveKey"]);
    return subtle().deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: TE.encode("CleanByte sealed box v1") },
      hk, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  async function seal(publicJwk, bytes, aad) {
    var pub = await subtle().importKey("jwk", publicJwk, { name: "ECDH", namedCurve: "P-256" }, false, []);
    var eph = await subtle().generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    var shared = await subtle().deriveBits({ name: "ECDH", public: pub }, eph.privateKey, 256);
    var epk = new Uint8Array(await subtle().exportKey("raw", eph.publicKey));
    var box = await lock(await sealKey(shared), bytes, aad);
    return { epk: epk, iv: box.iv, ct: box.ct };
  }
  async function openSealed(privateKey, sealed, aad) {
    try {
      var pub = await subtle().importKey("raw", u8(sealed.epk), { name: "ECDH", namedCurve: "P-256" }, false, []);
      var shared = await subtle().deriveBits({ name: "ECDH", public: pub }, privateKey, 256);
      return await unlock(await sealKey(shared), { iv: sealed.iv, ct: sealed.ct }, aad);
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
    newSigningPair: newSigningPair, importSigningPrivate: importSigningPrivate, sign: sign, verify: verify };
  if (typeof module === "object" && module.exports) module.exports = api; else root.CBCrypto = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
