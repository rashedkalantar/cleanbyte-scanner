/* CleanByte app: the scanner map (part 2, task 5, 2026-12-03).
   UMD: window.CBScannerMap in the browser (the dashboard makes it), module.exports in Node (the cloud scanner opens it).

   The scanner map tells a cloud scanner (running in the client's own Google Cloud) which department each file owner
   belongs to, and which public keys it may lock results with. The CleanByte server only stores it: the map is
   signed by an Admin and sealed to the scanner's own public seal key, so the server can neither read nor change it.

   doc (what the Admin signs):
     {v: 1, companyId, counter (whole number, grows with every new map), issuedAt (ms), adminId,
      owners: {email -> deptId}, left: [emails], sharedDriveIds: [ids] (optional),
      keys: {"company": {version, fingerprint}, "dept:<id>": {version, fingerprint}, ...}}
   Signed bytes: "CleanByte scanner map v1|" + canonical JSON of doc (keys sorted at every level), ECDSA P-256.
   Envelope (what scanner_set_map stores): {v: 1, epk, iv, ct} (base64), sealed with cbcrypto.seal to the scanner's
   public seal key, aad "CleanByte scanner map v1|<companyId>". Inside: JSON {doc, sig (base64), signJwk}.

   The scanner checks, before using anything in the map:
     - the Admin's signing key fingerprint equals the one in the scanner's own setup (CB_ADMIN_SIGN_FPR);
     - the signature; the company; the counter is not lower than the highest it has seen (no rollback);
     - and later, that every public key the server hands it matches keys[scope] (version and fingerprint). */
(function (root) {
  "use strict";
  var C = (typeof module === "object" && module.exports) ? require("./cbcrypto.js") : root.CBCrypto;
  var TE = new TextEncoder(), TD = new TextDecoder();
  var TAG = "CleanByte scanner map v1";
  var RESERVED = ["former", "shared", "unassigned"];  // groups CleanByte fills itself, never a person's department
  var DEPT = /^[a-z0-9_-]{1,64}$/, SCOPE = /^(company|dept:[a-z0-9_-]{1,64})$/;

  function canon(x) {
    if (Array.isArray(x)) return "[" + x.map(canon).join(",") + "]";
    if (x && typeof x === "object") return "{" + Object.keys(x).sort().map(function (k) { return JSON.stringify(k) + ":" + canon(x[k]); }).join(",") + "}";
    return JSON.stringify(x);
  }
  function fail(msg) { return new C.CBLockError(msg); }
  function normFpr(f) { return String(f || "").replace(/\s+/g, "").toUpperCase(); }
  function whole(n) { return typeof n === "number" && n >= 1 && Math.floor(n) === n; }

  // Throws a plain-English error for a doc that is not a valid scanner map.
  function check(doc) {
    if (!doc || typeof doc !== "object" || doc.v !== 1) throw new Error("The scanner map is not in a known format.");
    if (typeof doc.companyId !== "string" || !doc.companyId) throw new Error("The scanner map has no company.");
    if (!whole(doc.counter)) throw new Error("The scanner map counter must be a whole number from 1.");
    if (typeof doc.issuedAt !== "number") throw new Error("The scanner map has no date.");
    if (typeof doc.adminId !== "string" || !doc.adminId) throw new Error("The scanner map does not say which Admin made it.");
    if (!doc.owners || typeof doc.owners !== "object" || Array.isArray(doc.owners)) throw new Error("The scanner map has no owner list.");
    Object.keys(doc.owners).forEach(function (e) {
      if (e.indexOf("@") < 0) throw new Error("The scanner map has an owner without an email address.");
      if (typeof doc.owners[e] !== "string" || !DEPT.test(doc.owners[e])) throw new Error("The scanner map has a department id CleanByte cannot use.");
      if (RESERVED.indexOf(doc.owners[e]) >= 0) throw new Error("The scanner map puts a person in a reserved group (former, shared or unassigned).");
    });
    if (!Array.isArray(doc.left)) throw new Error("The scanner map has no list of people who left.");
    if (doc.sharedDriveIds !== undefined && !Array.isArray(doc.sharedDriveIds)) throw new Error("The scanner map's shared drive list is not a list.");
    if (!doc.keys || typeof doc.keys !== "object") throw new Error("The scanner map has no key list.");
    Object.keys(doc.keys).forEach(function (s) {
      var k = doc.keys[s];
      if (!SCOPE.test(s) || !k || !whole(k.version) || typeof k.fingerprint !== "string" || !k.fingerprint)
        throw new Error("The scanner map has a key entry CleanByte cannot use.");
    });
    if (!doc.keys.company) throw new Error("The scanner map has no company key.");
    return doc;
  }

  function signedBytes(doc) { return TE.encode(TAG + "|" + canon(doc)); }
  function sealAad(companyId) { return TE.encode(TAG + "|" + companyId); }

  // admin = {privateKey (ECDSA signing key), signJwk (its public key)}. Returns the envelope to store on the server.
  async function makeOwnerMap(doc, admin, scannerSealJwk) {
    check(doc);
    if (!admin || !admin.privateKey || !admin.signJwk) throw new Error("The Admin's signing key is needed to make the scanner map.");
    var d = JSON.parse(JSON.stringify(doc));
    var sig = await C.sign(admin.privateKey, signedBytes(d));
    var signJwk = { kty: admin.signJwk.kty, crv: admin.signJwk.crv, x: admin.signJwk.x, y: admin.signJwk.y };
    var inner = TE.encode(JSON.stringify({ doc: d, sig: C.b64(sig), signJwk: signJwk }));
    var box = await C.seal(scannerSealJwk, inner, sealAad(d.companyId));
    return { v: 1, epk: C.b64(box.epk), iv: C.b64(box.iv), ct: C.b64(box.ct) };
  }

  // opts = {companyId, adminFingerprint, minCounter}. Returns the checked doc. Throws CBLockError (plain English).
  async function openOwnerMap(envelope, sealPrivateKey, opts) {
    opts = opts || {};
    if (!envelope || envelope.v !== 1 || typeof envelope.ct !== "string") throw fail("There is no scanner map yet. Ask an Admin to set up the scanner map.");
    var inner;
    try {
      var bytes = await C.openSealed(sealPrivateKey, { epk: C.unb64(envelope.epk), iv: C.unb64(envelope.iv), ct: C.unb64(envelope.ct) }, sealAad(opts.companyId));
      inner = JSON.parse(TD.decode(bytes));
    } catch (e) { throw fail("The scanner map could not be opened with this scanner's key."); }
    if (!inner || !inner.doc || typeof inner.sig !== "string" || !inner.signJwk) throw fail("The scanner map is not signed.");
    var fpr = await C.fingerprint(inner.signJwk);
    if (!opts.adminFingerprint || normFpr(fpr) !== normFpr(opts.adminFingerprint)) throw fail("The scanner map was not signed by the Admin set up for this scanner.");
    var sig; try { sig = C.unb64(inner.sig); } catch (e) { throw fail("The scanner map's signature is not valid."); }
    if (!(await C.verify(inner.signJwk, signedBytes(inner.doc), sig))) throw fail("The scanner map's signature is not valid.");
    try { check(inner.doc); } catch (e) { throw fail(e.message); }
    if (inner.doc.companyId !== opts.companyId) throw fail("The scanner map is for another company.");
    if (inner.doc.counter < (opts.minCounter || 0)) throw fail("The scanner map is older than one this scanner already used. Ask an Admin to refresh the scanner map.");
    return inner.doc;
  }

  // A fresh map object for scanmodel (always a new object: scanmodel caches by object).
  function scanMap(doc) {
    var m = { owners: Object.assign({}, doc.owners), left: doc.left.slice() };
    if (doc.sharedDriveIds) m.sharedDriveIds = doc.sharedDriveIds.slice();
    return m;
  }

  var api = { makeOwnerMap: makeOwnerMap, openOwnerMap: openOwnerMap, check: check, scanMap: scanMap, canon: canon, normFpr: normFpr, TAG: TAG };
  if (typeof module === "object" && module.exports) module.exports = api; else root.CBScannerMap = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
