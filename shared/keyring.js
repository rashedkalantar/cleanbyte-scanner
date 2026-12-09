/* CleanByte app: key ring for client-held keys (2026-12-02).
   Pure: it returns records to store and never talks to the server. Everything runs on the person's own device.

   Scopes: "company", "dept:<id>", "person:<userId>". Each scope has a key pair and a version; its private key is
   sealed once per holder (holder id -> sealed box). Writing needs only the scope's public key.

   Record shapes (all JSON, bytes as base64, ready for a Postgres jsonb column):
     member      {companyId, userId, publicJwk, signJwk?, pass: {salt, iv, ct}, prf?: {iv, ct}, pin?: {iv, ct}}
                 payload locked with PBKDF2(passphrase, salt); aad "companyId|member|userId|<pinTag>".
                 payload (part 2): JSON {"s": sealing private key pkcs8, "g": signing private key pkcs8} (base64), so the
                 signing key sits in the same pin-bound boxes. Older records hold the raw sealing pkcs8 only (no signJwk);
                 they get a signing key at the next passphrase unlock (addSigningKey). signJwk (ECDSA P-256 public key) is
                 checked against the signing key inside the box at every unlock, so a swapped or stripped signJwk fails.
                 prf copy: AES key = HKDF-SHA256(prf bytes, info "CleanByte passkey v1");
                 aad "companyId|member|userId|prf|<pinTag>".
                 pinTag = "nopin" without a pin, else "pin:<pin.iv>.<pin.ct>" (base64), so removing or swapping the pin
                 makes both unlock boxes fail. Pinning later therefore re-locks them (needs the passphrase).
                 Remaining limit (security review): the server could roll a member back to an older pass box and pin
                 from before a later pin; nothing here detects that rollback.
                 pin: the recovery public key this member trusts, locked (AES-GCM, so authenticated) with a key only the
                 member can make: HKDF-SHA256(ECDH(own private key, own public key), info "CleanByte member pin v1");
                 aad "companyId|member|userId|pin". Me.recoveryJwk comes only from this pin (or from recover()).
     scopeRecord {companyId, scope, version, publicJwk, recoveryJwk?, sealed: {holderId: {epk, iv, ct}}}
                 sealed aad "companyId|scope|version|holderId". recoveryJwk is informational only (the source for a
                 newcomer's first pin); it is never used to decide whom to seal to.
     recovery    {companyId, publicJwk, lock: {iv, ct}}
                 private key locked with AES key = HKDF-SHA256(32 recovery bytes, info "CleanByte recovery key v1");
                 aad "companyId|recovery". Holder id "recovery" is sealed into every company and department scope.
     item row    {scope, name, version, rev, signer, sig, blob: {k: {epk, iv, ct}, iv, ct}}
                 fresh AES-256 item key per write, sealed to the scope's public key; data aad "companyId|scope|name|version",
                 item key aad "companyId|scope|name|version|key". version = scope key version (vault_items.key_version);
                 rev = row revision (vault_items.version, default 1).
                 sig = base64 ECDSA P-256 / SHA-256 signature (64 bytes r|s) by the writer `signer` (member user id, or a
                 scanner id from Task 4) over UTF-8 "companyId|scope|name|rev|version|" + canonical JSON of blob
                 (keys sorted at every level, as jsonb may reorder them).
   Me (memory only): {userId, companyId, privateKey, recoveryJwk, pinTag, scopes: Map<scope, CryptoKey>,
                      versions: Map<scope, version>, keys: Map<"scope#version", CryptoKey>,
                      signKey, signJwk, signer: {id, privateKey} | null, needsSigningKey, legacySession, companySigned}
   member.flags (optional): {iv, ct} facts locked with HKDF(ECDH(own, own), "CleanByte member flags v1"),
                      aad "companyId|member|userId|flags"; JSON {companySigned: true}. See setCompanySigned.
   signerKeys (readItem): {signerId: {publicJwk, role, depts, scopes?, removedAt?}}; readItem also checks the signer may
                      write the row's scope and name (mayWrite; scanners from guard.js scannerSigners: scopes "dept:*"). The caller builds it from members.sign_jwk checked
                      against the browser's key pins (guard.js signerKeys) plus its own key from Me.

   Trust: public keys in records come from the server, so they are checked, not trusted. Unlocking refuses a member or
   scope record whose publicJwk does not match the private key it opened; rotate/newScope/grant seal to recovery only
   with the member's own pinned recovery key, never with a recoveryJwk read from a record.
   Item authorship (part 2): every item is signed by its writer and readItem refuses an item whose signature does not
   verify with signerKeys[row.signer], or that was saved after that signer was removed (row.updatedAt > removedAt).
   Unsigned items open only with {allowUnsigned: true} (before the company's signed_since). Remaining limits: a
   removed signer together with the server can still back-date a row; the server can roll an item back to an older
   signed revision of the same item (rev is signed, so it cannot relabel it as newer).
   Further remaining limits (task 1 review, for the security review):
   (1) role and depts used by mayWrite come unpinned from the server, so a compromised server can promote a pinned
       signer (for example let an employee's key sign company items). Real fix: role records signed by an admin.
   (2) SIGNING_CUTOFF (vault.js) is compared with updated_at, which the server sets.
   (3) The server can replay a member record from before signatures on a fresh device. That recreates a legacy
       session there; other browsers' key pins flag the new signing key it makes.
   (4) A legacy unlock that stops before re-signing leaves pre-cutoff unsigned rows readable only through local copies
       (the next unlock is not a legacy session). */
(function (root) {
  "use strict";
  var C = (typeof module === "object" && module.exports) ? require("./cbcrypto.js") : root.CBCrypto;
  var subtle = function () { return globalThis.crypto.subtle; };
  var TE = new TextEncoder(), TD = new TextDecoder();
  var RECOVERY = "recovery";

  function aad() { return TE.encode(Array.prototype.join.call(arguments, "|")); }
  function id(x, what) {
    if (typeof x !== "string" || !x || x.indexOf("|") >= 0 || x.indexOf("#") >= 0)
      throw new Error(what + " must be a non-empty text without | or #.");
    return x;
  }
  function scopeName(s) {
    id(s, "Scope");
    if (s !== "company" && !/^dept:./.test(s) && !/^person:./.test(s)) throw new Error("Unknown scope: " + s);
    return s;
  }
  // Person items belong to the person only: person scopes are never sealed to recovery or admins.
  function isPerson(scope) { return scope.indexOf("person:") === 0; }

  function enc(box) {
    var out = {}; Object.keys(box).forEach(function (k) { out[k] = C.b64(box[k]); }); return out;
  }
  function dec(box) {
    var out = {}; Object.keys(box).forEach(function (k) { out[k] = C.unb64(box[k]); }); return out;
  }
  function clone(o) { return JSON.parse(JSON.stringify(o)); }
  function pubJwk(j) { return { kty: j.kty, crv: j.crv, x: j.x, y: j.y }; }
  async function publicOf(privateKey) { return pubJwk(await subtle().exportKey("jwk", privateKey)); }
  function sameKey(a, b) { return !!a && !!b && a.crv === b.crv && a.x === b.x && a.y === b.y; }

  async function hkdfAes(bytes, info) {
    var b = bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : bytes;
    if (!(b instanceof Uint8Array)) throw new TypeError("Expected bytes (Uint8Array or ArrayBuffer).");
    if (b.length < 16) throw new Error("Need at least 16 bytes of key material.");
    var base = await subtle().importKey("raw", b, "HKDF", false, ["deriveKey"]);
    return subtle().deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: TE.encode(info) },
      base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  var prfKey = function (prf) { return hkdfAes(prf, "CleanByte passkey v1"); };
  var recoveryKey = function (bytes32) { return hkdfAes(bytes32, "CleanByte recovery key v1"); };

  // Self keys: only the holder of the member's private key can derive them (pin box, flags box).
  async function selfKey(privateKey, info) {
    var pub = await subtle().importKey("jwk", await publicOf(privateKey), { name: "ECDH", namedCurve: "P-256" }, false, []);
    var shared = new Uint8Array(await subtle().deriveBits({ name: "ECDH", public: pub }, privateKey, 256));
    var key = await hkdfAes(shared, info);
    shared.fill(0);
    return key;
  }
  function pinKey(privateKey) { return selfKey(privateKey, "CleanByte member pin v1"); }
  // Flags box (task 1 fix I2): facts only this member can write, e.g. {companySigned: true} = "I have seen this
  // company require signed items". The server can drop the box but not forge or edit it; a box that does not open
  // counts as companySigned (fails closed). Dropping it only matters in a legacy session (see readItem callers).
  async function readFlags(member, privateKey) {
    if (!member.flags) return {};
    try {
      return JSON.parse(TD.decode(await C.unlock(await selfKey(privateKey, "CleanByte member flags v1"), dec(member.flags),
        aad(member.companyId, "member", member.userId, "flags"))));
    } catch (e) { return { companySigned: true }; }
  }
  async function makePin(companyId, userId, privateKey, recoveryJwk) {
    return enc(await C.lock(await pinKey(privateKey), TE.encode(JSON.stringify(pubJwk(recoveryJwk))),
      aad(companyId, "member", userId, "pin")));
  }
  async function readPin(member, privateKey) {
    if (!member.pin) return null;
    var bytes = await C.unlock(await pinKey(privateKey), dec(member.pin), aad(member.companyId, "member", member.userId, "pin"));
    return JSON.parse(TD.decode(bytes));
  }

  function pinTag(pin) { return pin ? "pin:" + pin.iv + "." + pin.ct : "nopin"; }
  function passAad(member) { return aad(member.companyId, "member", member.userId, pinTag(member.pin)); }
  function prfAad(member) { return aad(member.companyId, "member", member.userId, "prf", pinTag(member.pin)); }

  // Box payload: {seal, sign}. sign is null for records made before part 2 (raw pkcs8 payload).
  async function pack(keys) {
    if (!keys.sign) return C.exportPrivate(keys.seal);
    return TE.encode(JSON.stringify({ s: C.b64(await C.exportPrivate(keys.seal)), g: C.b64(await C.exportPrivate(keys.sign)) }));
  }
  async function unpack(bytes) {
    if (bytes[0] === 0x7b) {   // "{": part 2 payload
      var o; try { o = JSON.parse(TD.decode(bytes)); } catch (e) { throw new C.CBLockError("Could not unlock this."); }
      return { seal: await C.importPrivate(C.unb64(o.s)), sign: o.g ? await C.importSigningPrivate(C.unb64(o.g)) : null };
    }
    return { seal: await C.importPrivate(bytes), sign: null };
  }

  // member needs companyId, userId and (optional) pin: the pin is bound into the box's aad.
  // keys = {seal, sign?}: the payload (see the header).
  async function lockWithPassphrase(member, keys, passphrase) {
    var salt = C.randomBytes(16);
    var box = await C.lock(await C.passphraseKey(passphrase, salt), await pack(keys), passAad(member));
    return { salt: C.b64(salt), iv: C.b64(box.iv), ct: C.b64(box.ct) };
  }
  async function lockWithPrf(member, keys, prfBytes) {
    return enc(await C.lock(await prfKey(prfBytes), await pack(keys), prfAad(member)));
  }
  async function openPass(member, passphrase) {
    var p = dec(member.pass);
    var key = await C.passphraseKey(passphrase, p.salt);
    return unpack(await C.unlock(key, { iv: p.iv, ct: p.ct }, passAad(member)));
  }
  function keysOf(me) { return { seal: me.privateKey, sign: me.signKey || null }; }

  function emptyMe(companyId, userId, privateKey) {
    return { userId: userId, companyId: companyId, privateKey: privateKey, recoveryJwk: null,
      scopes: new Map(), versions: new Map(), keys: new Map(), signKey: null, signJwk: null, signer: null, needsSigningKey: false };
  }
  function setSigning(me, signKey, signJwk) {
    me.signKey = signKey; me.signJwk = signJwk ? pubJwk(signJwk) : null;
    me.signer = signKey ? { id: me.userId, privateKey: signKey } : null;
    me.needsSigningKey = !signKey;
  }
  function remember(me, scope, version, key) {
    me.keys.set(scope + "#" + version, key);
    if (!me.versions.has(scope) || me.versions.get(scope) <= version) { me.scopes.set(scope, key); me.versions.set(scope, version); }
  }

  // Opens every scope record sealed to this Me (by userId, or "recovery" for a recovered Me). Others are skipped.
  // Final review: one bad scope record (cannot be opened, or its public key was changed) is skipped and listed in
  // me.warnings [{scope, version, message}] (and the console) instead of stopping the unlock for everyone. The
  // person's own member record is checked before this (openPass / readPin) and still stops the unlock.
  async function openScopes(me, scopeRecords) {
    me.warnings = [];
    for (var i = 0; i < (scopeRecords || []).length; i++) {
      var r = scopeRecords[i];
      if (r.companyId !== me.companyId) continue;
      var box = r.sealed && r.sealed[me.userId];
      if (!box) continue;
      try {
        var pk = await C.importPrivate(await C.openSealed(me.privateKey, dec(box), aad(r.companyId, r.scope, r.version, me.userId)));
        // The server hands out publicJwk: refuse a record whose public key is not the one of the key it holds.
        if (!sameKey(await publicOf(pk), r.publicJwk)) throw new C.CBLockError("The key record for " + r.scope + " was changed.");
        remember(me, r.scope, r.version, pk);
      } catch (e) {
        var w = { scope: r.scope, version: r.version, message: (e && e.message) || "This key record could not be opened." };
        me.warnings.push(w);
        if (typeof console !== "undefined" && console.warn) console.warn("CleanByte: skipped key record " + r.scope + " v" + r.version + ": " + w.message);
      }
    }
    return me;
  }

  async function sealTo(record, holderId, publicJwk, privateKey) {
    record.sealed[id(holderId, "Holder")] = enc(await C.seal(publicJwk, await C.exportPrivate(privateKey),
      aad(record.companyId, record.scope, record.version, holderId)));
  }

  // holders: [{userId, publicJwk}]. Company and department scopes are also sealed to recovery (the caller's pin).
  async function makeScope(companyId, scope, version, holders, recoveryJwk) {
    scopeName(scope);
    holders = holders || [];
    // Person items belong to the person only: exactly the owner, never admins or recovery.
    if (isPerson(scope) && !(holders.length === 1 && holders[0].userId === scope.slice(7)))
      throw new Error("A person scope is held by that person only.");
    if (!isPerson(scope) && !recoveryJwk) throw new Error("Pin the company recovery key first.");
    var kp = await C.newKeyPair();
    var rec = { companyId: companyId, scope: scope, version: version, publicJwk: kp.publicJwk, sealed: {} };
    for (var i = 0; i < holders.length; i++) await sealTo(rec, holders[i].userId, holders[i].publicJwk, kp.privateKey);
    if (!isPerson(scope)) {
      rec.recoveryJwk = pubJwk(recoveryJwk);
      await sealTo(rec, RECOVERY, recoveryJwk, kp.privateKey);
    }
    return { record: rec, privateKey: kp.privateKey };
  }

  async function newMember(opts) {
    var companyId = id(opts.companyId, "Company id"), userId = id(opts.userId, "User id");
    if (userId === RECOVERY) throw new Error("\"recovery\" is reserved.");
    var kp = await C.newKeyPair(), sp = await C.newSigningPair();
    var member = { companyId: companyId, userId: userId, publicJwk: kp.publicJwk, signJwk: sp.publicJwk };
    member.pass = await lockWithPassphrase(member, { seal: kp.privateKey, sign: sp.privateKey }, opts.passphrase);
    return member;
  }

  async function createCompany(opts) {
    var companyId = id(opts.companyId, "Company id"), userId = id(opts.userId, "User id");
    if (userId === RECOVERY) throw new Error("\"recovery\" is reserved.");
    var kp = await C.newKeyPair(), sp = await C.newSigningPair();
    var member = { companyId: companyId, userId: userId, publicJwk: kp.publicJwk, signJwk: sp.publicJwk };

    var bytes = C.randomBytes(32), rkp = await C.newKeyPair();
    var rbox = await C.lock(await recoveryKey(bytes), await C.exportPrivate(rkp.privateKey), aad(companyId, RECOVERY));
    var recovery = { words: await C.recoveryWords(bytes),
      record: { companyId: companyId, publicJwk: rkp.publicJwk, lock: { iv: C.b64(rbox.iv), ct: C.b64(rbox.ct) } } };
    bytes.fill(0);
    member.pin = await makePin(companyId, userId, kp.privateKey, rkp.publicJwk);
    member.pass = await lockWithPassphrase(member, { seal: kp.privateKey, sign: sp.privateKey }, opts.passphrase); // after the pin: binds it

    var holders = [{ userId: userId, publicJwk: kp.publicJwk }], scopes = [];
    var names = ["company", "dept:unassigned", "dept:former", "person:" + userId];
    for (var i = 0; i < names.length; i++) scopes.push((await makeScope(companyId, names[i], 1, holders, rkp.publicJwk)).record);
    return { member: member, scopes: scopes, recovery: recovery };
  }

  // The signing key in the box and signJwk on the record must agree: both present and equal, or both absent (a record
  // from before part 2). Anything else means the record was changed on the server.
  async function checkSigning(member, keys) {
    if (!member.signJwk && !keys.sign) return;
    if (!member.signJwk || !keys.sign || !sameKey(await publicOf(keys.sign), member.signJwk))
      throw new C.CBLockError("This member record was changed.");
  }
  async function startMe(member, keys, scopeRecords) {
    var pk = keys.seal;
    if (!sameKey(await publicOf(pk), member.publicJwk)) throw new C.CBLockError("This member record was changed.");
    await checkSigning(member, keys);
    var me = emptyMe(member.companyId, member.userId, pk);
    setSigning(me, keys.sign, member.signJwk);
    // Legacy session: this unlock opened a record from before signatures. Stays true for the whole session (also after
    // addSigningKey), so only this one session may read and re-sign old unsigned items.
    me.legacySession = !keys.sign;
    me.companySigned = !!(await readFlags(member, pk)).companySigned;
    me.recoveryJwk = await readPin(member, pk);
    me.pinTag = pinTag(member.pin); // the pin state this unlock proved; checked before writing new unlock boxes
    return openScopes(me, scopeRecords);
  }

  async function unlockMember(member, passphrase, scopeRecords) {
    return startMe(member, await openPass(member, passphrase), scopeRecords);
  }

  async function unlockMemberWithPrf(member, prfBytes, scopeRecords) {
    if (!member.prf) throw new C.CBLockError("No passkey is set up for this person.");
    var keys = await unpack(await C.unlock(await prfKey(prfBytes), dec(member.prf), prfAad(member)));
    return startMe(member, keys, scopeRecords);
  }

  function ownMember(me, member) {
    if (me.userId !== member.userId || me.companyId !== member.companyId) throw new Error("This is not your own key.");
  }
  // Before writing a new unlock box: the member record handed in (it may come from the server) must carry the same
  // pin me was unlocked with and me's own public key. Otherwise a pin-stripped record would get a valid "nopin" box.
  async function checkOwnRecord(me, member) {
    ownMember(me, member);
    if (typeof me.pinTag !== "string" || pinTag(member.pin) !== me.pinTag)
      throw new C.CBLockError("This member record does not match the one you unlocked.");
    if (!sameKey(await publicOf(me.privateKey), member.publicJwk)) throw new C.CBLockError("This member record was changed.");
    if (!sameKey(me.signJwk, member.signJwk) && (me.signJwk || member.signJwk)) throw new C.CBLockError("This member record was changed.");
  }

  // Trust on first use: a member granted company or department scopes later pins the recovery key once
  // (for example from the recoveryJwk of the record grant() returned). A different existing pin is never replaced.
  // The pin is bound into the unlock boxes, so pinning re-locks them: secrets = {passphrase, prfBytes?}.
  // The passphrase is required (checked against the current pass box first, which also proves member.pin is
  // untouched); the passkey copy is re-locked when prfBytes are given, otherwise dropped (add the passkey again).
  // The dashboard pins at the next unlock, when the person has just typed their passphrase.
  async function pinRecovery(me, member, recoveryJwk, secrets) {
    await checkOwnRecord(me, member);
    if (!recoveryJwk || recoveryJwk.kty !== "EC" || recoveryJwk.crv !== "P-256" || !recoveryJwk.x || !recoveryJwk.y)
      throw new Error("No valid recovery key to pin.");
    if (!secrets || typeof secrets.passphrase !== "string") throw new Error("Pinning needs the passphrase.");
    var keys = await openPass(member, secrets.passphrase), pk = keys.seal;
    if (!sameKey(await publicOf(pk), member.publicJwk)) throw new C.CBLockError("This member record was changed.");
    await checkSigning(member, keys);
    var current = (await readPin(member, pk)) || me.recoveryJwk;
    if (current && !sameKey(current, recoveryJwk)) throw new Error("A different recovery key is already pinned.");
    var out = clone(member);
    out.pin = await makePin(member.companyId, member.userId, pk, recoveryJwk);
    out.pass = await lockWithPassphrase(out, keys, secrets.passphrase);
    if (secrets.prfBytes) out.prf = await lockWithPrf(out, keys, secrets.prfBytes); else delete out.prf;
    me.recoveryJwk = pubJwk(recoveryJwk);
    me.pinTag = pinTag(out.pin);
    return out;
  }

  async function addPasskey(me, member, prfBytes) {
    await checkOwnRecord(me, member);
    var out = clone(member); out.prf = await lockWithPrf(out, keysOf(me), prfBytes); return out;
  }

  async function resetPassphrase(me, member, newPassphrase) {
    await checkOwnRecord(me, member);
    var out = clone(member);
    out.pass = await lockWithPassphrase(out, keysOf(me), newPassphrase);
    return out;
  }

  // Records in the member's own locked record that this company requires signed items (task 1 fix I2). Needs only
  // the unlocked Me (no passphrase). Returns the new member record to save.
  async function setCompanySigned(me, member) {
    await checkOwnRecord(me, member);
    var flags = Object.assign({}, member.flags ? await readFlags(member, me.privateKey) : {}, { companySigned: true });
    var out = clone(member);
    out.flags = enc(await C.lock(await selfKey(me.privateKey, "CleanByte member flags v1"), TE.encode(JSON.stringify(flags)),
      aad(member.companyId, "member", member.userId, "flags")));
    me.companySigned = true;
    return out;
  }

  // Upgrade (part 2): a member record from before signatures gets a signing key. Needs the passphrase (checked against
  // the current pass box, which also proves the record and pin are untouched). The passkey box is re-locked when
  // prfBytes are given, otherwise dropped (add the passkey again), as in pinRecovery. Never replaces an existing key.
  async function addSigningKey(me, member, secrets) {
    await checkOwnRecord(me, member);
    if (member.signJwk || me.signKey) throw new Error("This person already has a signing key.");
    if (!secrets || typeof secrets.passphrase !== "string") throw new Error("Adding a signing key needs the passphrase.");
    var keys = await openPass(member, secrets.passphrase);
    if (!sameKey(await publicOf(keys.seal), member.publicJwk)) throw new C.CBLockError("This member record was changed.");
    if (keys.sign) throw new C.CBLockError("This member record was changed.");
    var sp = await C.newSigningPair();
    keys.sign = sp.privateKey;
    var out = clone(member);
    out.signJwk = sp.publicJwk;
    out.pass = await lockWithPassphrase(out, keys, secrets.passphrase);
    if (secrets.prfBytes) out.prf = await lockWithPrf(out, keys, secrets.prfBytes); else delete out.prf;
    setSigning(me, sp.privateKey, sp.publicJwk);
    return out;
  }

  function heldKey(me, scope, version) {
    var k = me.keys.get(scope + "#" + version);
    if (!k) throw new C.CBLockError("You do not hold the key for " + scope + ".");
    return k;
  }

  // Adds a holder to the current version of a scope. Existing holders are kept; recovery is sealed again with the
  // granter's own pinned key (so a recoveryJwk edited on the server is never used).
  async function grant(me, scopeRecords, scope, memberPublicJwk, memberUserId) {
    var rec = scopeRecords.filter(function (r) { return r.scope === scope && r.companyId === me.companyId; })
      .sort(function (a, b) { return b.version - a.version; })[0];
    if (!rec) throw new Error("No such scope: " + scope);
    if (isPerson(scope) && memberUserId !== scope.slice(7)) throw new Error("Person scopes belong to that person only.");
    if (!isPerson(scope) && !me.recoveryJwk) throw new Error("Pin the company recovery key first.");
    var out = clone(rec), pk = heldKey(me, rec.scope, rec.version);
    if (!sameKey(await publicOf(pk), rec.publicJwk)) throw new C.CBLockError("The key record for " + scope + " was changed.");
    await sealTo(out, memberUserId, memberPublicJwk, pk);
    if (!isPerson(scope)) {
      out.recoveryJwk = pubJwk(me.recoveryJwk);
      await sealTo(out, RECOVERY, me.recoveryJwk, pk);
    }
    return out;
  }

  // New key pair and version, sealed for remainingHolders only (plus recovery, from me's pin, for company and
  // department scopes). Older keys stay in me.keys so the caller can read old items and write them again.
  async function rotate(me, scopeRecord, remainingHolders) {
    var version = scopeRecord.version + 1;
    var made = await makeScope(scopeRecord.companyId, scopeRecord.scope, version, remainingHolders || [], me.recoveryJwk);
    if (made.record.sealed[me.userId]) remember(me, scopeRecord.scope, version, made.privateKey);
    return { scopeRecord: made.record, version: version };
  }

  // A new scope (e.g. "dept:sales" or "person:<userId>"). The caller lists the holders; recovery (me's pin) is added
  // for company and department scopes. me is added to its own key ring if it is one of the holders.
  async function newScope(me, scope, holders) {
    var made = await makeScope(me.companyId, scope, 1, holders || [], me.recoveryJwk);
    if (made.record.sealed[me.userId]) remember(me, scope, 1, made.privateKey);
    return made.record;
  }

  // Canonical JSON: object keys sorted at every level (jsonb does not keep key order).
  function canon(x) {
    if (Array.isArray(x)) return "[" + x.map(canon).join(",") + "]";
    if (x && typeof x === "object") return "{" + Object.keys(x).sort().map(function (k) { return JSON.stringify(k) + ":" + canon(x[k]); }).join(",") + "}";
    return JSON.stringify(x);
  }
  function signedBytes(co, scope, name, rev, version, blob) {
    return TE.encode([co, scope, name, rev, version, ""].join("|") + canon(blob));
  }
  function revOf(rev) {
    var r = rev === undefined || rev === null ? 1 : rev;
    if (typeof r !== "number" || !(r >= 1) || Math.floor(r) !== r) throw new Error("Row revision must be a whole number from 1.");
    return r;
  }

  // signer = {id, privateKey} (Me.signer, or a scanner in Task 4). rev = the row revision this write will be saved as.
  async function writeItem(scopeRecord, name, json, signer, rev) {
    var scope = scopeName(scopeRecord.scope), v = scopeRecord.version, co = scopeRecord.companyId;
    if (typeof name !== "string" || !name) throw new Error("Item name must be a non-empty text.");
    if (!signer || !signer.privateKey) throw new Error("A writer's signature is required.");
    var signerId = id(signer.id, "Signer id"), r = revOf(rev);
    var raw = C.randomBytes(32);
    var itemKey = await subtle().importKey("raw", raw, "AES-GCM", false, ["encrypt"]);
    var box = await C.lock(itemKey, TE.encode(JSON.stringify(json)), aad(co, scope, name, v));
    var k = await C.seal(scopeRecord.publicJwk, raw, aad(co, scope, name, v, "key"));
    raw.fill(0);
    var blob = { k: enc(k), iv: C.b64(box.iv), ct: C.b64(box.ct) };
    var sig = await C.sign(signer.privateKey, signedBytes(co, scope, name, r, v, blob));
    return { scope: scope, name: name, version: v, rev: r, signer: signerId, sig: C.b64(sig), blob: blob };
  }

  // May this signer write this item? (task 1 fix I1; mirrors private.can_write_scope.) who = {role, depts, scopes?}:
  // person:<id> only that person; company only admins; dept:<id> admins or that department's head.
  // who.scopes = "dept:*" (part 2, Task 4): a cloud scanner (guard.js scannerSigners). It may write only what
  // public.scanner_put accepts: "scan-<source>/<dept scope>/<b:bits or meta>" in that department scope and the one company
  // item "scan-status-<source>", where <source> is google or dropbox. Its rule wins over any role. who.scopes as a list: exactly those department scopes.
  var SCAN_CHUNK = /^(b:[01]{0,32}|meta)$/, SCAN_DEPT = /^dept:[a-z0-9_-]{1,64}$/;
  function scannerMayWrite(scope, name) {
    if (typeof name !== "string") return false;
    if (scope === "company") return name === "scan-status-google" || name === "scan-status-dropbox";
    if (!SCAN_DEPT.test(scope)) return false;
    var src = name.indexOf("scan-google/") === 0 ? "google" : name.indexOf("scan-dropbox/") === 0 ? "dropbox" : "";
    if (!src) return false;
    var pre = "scan-" + src + "/" + scope + "/";
    return name.indexOf(pre) === 0 && SCAN_CHUNK.test(name.slice(pre.length));
  }
  function mayWrite(who, signerId, scope, name) {
    if (who.scopes === "dept:*") return scannerMayWrite(scope, name);
    if (Array.isArray(who.scopes)) return scope.indexOf("dept:") === 0 && who.scopes.indexOf(scope) >= 0;
    if (isPerson(scope)) return scope === "person:" + signerId;
    if (who.role === "admin" || who.role === "super_admin") return true;
    // Admin record confirmations "records-<source>/<dept scope>" (part 3 review fix 1; migration 0021): Admins only.
    if (typeof name === "string" && /^records-(?:google|dropbox|b2)\//.test(name)) return false;
    if (scope.indexOf("dept:") === 0) return who.role === "dept_head" && Array.isArray(who.depts) && who.depts.indexOf(scope.slice(5)) >= 0;
    return false;
  }

  // signerKeys: {signerId: {publicJwk, role, depts, scopes?, removedAt?}}; row.updatedAt (server time) is compared with
  // removedAt. opts.allowUnsigned: open a row without signer/sig (the caller decides: legacy session only).
  async function checkSignature(me, row, signerKeys, opts) {
    if (!row.sig && !row.signer) {
      if (opts && opts.allowUnsigned) return;
      throw new C.CBLockError("This item is not signed by its writer.");
    }
    var who = signerKeys && typeof row.signer === "string" && Object.prototype.hasOwnProperty.call(signerKeys, row.signer) ? signerKeys[row.signer] : null;
    if (!who || !who.publicJwk || typeof row.sig !== "string") throw new C.CBLockError("This item was written by someone CleanByte cannot check.");
    if (!mayWrite(who, row.signer, row.scope, row.name)) throw new C.CBLockError("This item was written by someone who may not write it.");
    if (who.removedAt) {
      var removed = Date.parse(who.removedAt), at = Date.parse(row.updatedAt);
      if (!(at <= removed)) throw new C.CBLockError("This item was saved after its writer was removed.");
    }
    var sig; try { sig = C.unb64(row.sig); } catch (e) { throw new C.CBLockError("This item's signature is not valid."); }
    var rev; try { rev = revOf(row.rev); } catch (e) { throw new C.CBLockError("This item's signature is not valid."); }
    if (!(await C.verify(who.publicJwk, signedBytes(me.companyId, row.scope, row.name, rev, row.version, row.blob), sig)))
      throw new C.CBLockError("This item's signature is not valid.");
  }

  // Who signed a row, for readers that weigh an item by its writer's role (part 3: record confirmations from someone
  // who is not an Admin can only make protection stricter). {id, role} from signerKeys (role null for a scanner),
  // or null for an unsigned row or an unknown signer. Call after readItem accepted the row.
  function signerOf(row, signerKeys) {
    if (!row || typeof row.signer !== "string" || !signerKeys || !Object.prototype.hasOwnProperty.call(signerKeys, row.signer)) return null;
    var who = signerKeys[row.signer] || {};
    return { id: row.signer, role: who.scopes ? null : (who.role || null) };
  }

  async function readItem(me, row, signerKeys, opts) {
    var pk = heldKey(me, row.scope, row.version), co = me.companyId;
    await checkSignature(me, row, signerKeys, opts);
    var raw = await C.openSealed(pk, dec(row.blob.k), aad(co, row.scope, row.name, row.version, "key"));
    var itemKey = await subtle().importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
    raw.fill(0);
    var bytes = await C.unlock(itemKey, { iv: C.unb64(row.blob.iv), ct: C.unb64(row.blob.ct) }, aad(co, row.scope, row.name, row.version));
    return JSON.parse(TD.decode(bytes));
  }

  async function recover(words, recoveryRecord, scopeRecords) {
    var bytes = await C.wordsToBytes(words);
    var key = await recoveryKey(bytes);
    bytes.fill(0);
    var pk = await C.importPrivate(await C.unlock(key, dec(recoveryRecord.lock), aad(recoveryRecord.companyId, RECOVERY)));
    var me = emptyMe(recoveryRecord.companyId, RECOVERY, pk);
    me.recoveryJwk = await publicOf(pk); // from the key itself, not from the stored record
    return openScopes(me, scopeRecords);
  }

  var api = { createCompany: createCompany, newMember: newMember, unlockMember: unlockMember,
    unlockMemberWithPrf: unlockMemberWithPrf, addPasskey: addPasskey, resetPassphrase: resetPassphrase,
    pinRecovery: pinRecovery, openScopes: openScopes, newScope: newScope, grant: grant, rotate: rotate,
    writeItem: writeItem, readItem: readItem, signerOf: signerOf, recover: recover, addSigningKey: addSigningKey, setCompanySigned: setCompanySigned, mayWrite: mayWrite, canon: canon };
  if (typeof module === "object" && module.exports) module.exports = api; else root.CBKeyring = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
