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
     - and later, that every public key the server hands it matches keys[scope] (version and fingerprint).

   Map v2 (part 3, task 5, 2026-12-06): the same fields plus
     records: {<scope>: {<folderId>: {type, admin, raise?}}}  confirmed record folders as readers honour them
              (records.js mergeForScanner of the dashboard's readRecords for Google Drive), and
     periods: {accounting, tax, vat}  keeping periods in whole years (1 to 100), as set in the settings.
   Task 7 review fix 3 (2026-12-09), optional in v2:
     archived: {google|dropbox: {ids: [stored file ids CleanByte archived or zipped, newest first, at most
               ARCHIVED_MAX], dest?: the company's chosen archive folder}}, so scanner results never suggest them again.
   No limits (2026-12-10): more archived ids than ARCHIVED_MAX go in extra parts (splitArchived): the map keeps the first
   ARCHIVED_MAX ids and lists every further part by the SHA-256 of {src, ids} (archived.<src>.parts). Each part is sealed
   to the scanner alone (makeArchivedPart, aad "CleanByte scanner map v1|archived|<companyId>") and stored next to the
   map (scanner_set_map_part). The scanner uses a part only when its hash is listed in the signed map
   (openArchivedParts), so the server can neither read, change nor add archived ids.
   The signed bytes and the TAG do not change; doc.v says which format it is. A v1 map still opens: the scanner then
   uses the guesses and the default periods (recordsOpts). */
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
  var node = typeof module === "object" && module.exports;
  function RC() { return node ? require("./records.js") : root.CBRecords; }   // looked up when used (load order)
  var TYPES = ["accounting", "tax", "vat", "personal", "none"], PERIOD_KEYS = ["accounting", "tax", "vat"];
  function plain(o) { return !!o && typeof o === "object" && !Array.isArray(o); }
  function checkRecords(recs) {
    if (!plain(recs)) throw new Error("The scanner map's record list is not in a known format.");
    Object.keys(recs).forEach(function (s) {
      if (!SCOPE.test(s) || !plain(recs[s])) throw new Error("The scanner map has a record entry for a group CleanByte cannot use.");
      Object.keys(recs[s]).forEach(function (id) {
        var e = recs[s][id];
        if (!id || id.length > 1024 || !plain(e) || TYPES.indexOf(e.type) < 0 || typeof e.admin !== "boolean")
          throw new Error("The scanner map has a record entry CleanByte cannot use.");
        if (e.raise !== undefined && (!Array.isArray(e.raise) || e.raise.some(function (t) { return TYPES.indexOf(t) < 0; })))
          throw new Error("The scanner map has a record entry CleanByte cannot use.");
      });
    });
  }
  function checkPeriods(p) {
    if (!plain(p) || PERIOD_KEYS.some(function (k) { return !whole(p[k]) || p[k] > 100; }))
      throw new Error("The scanner map's keeping periods must be whole years from 1 to 100.");
  }

  // At most ARCHIVED_MAX archived ids per item (the map or one part, about 1 MB); any more go in further parts.
  var ARCHIVED_MAX = 20000, ARCH_SRC = ["google", "dropbox"], HASH = /^[0-9a-f]{64}$/;
  function goodDir(d) { return typeof d === "string" && d.length > 0 && d.length <= 1024 && d.charAt(0) !== "/" && !d.split("/").some(function (x) { return !x || x === "." || x === ".."; }); }
  function checkArchived(a) {
    var bad = "The scanner map's archived list is not in a known format.";
    if (!plain(a)) throw new Error(bad);
    Object.keys(a).forEach(function (src) {
      var e = a[src];
      if (ARCH_SRC.indexOf(src) < 0 || !plain(e) || !Array.isArray(e.ids) || e.ids.length > ARCHIVED_MAX) throw new Error(bad);
      if (e.ids.some(function (id) { return typeof id !== "string" || !id || id.length > 1024; })) throw new Error(bad);
      if (e.dest !== undefined && !goodDir(e.dest)) throw new Error(bad);
      if (e.base !== undefined && !goodBase(e.base)) throw new Error(bad);
      if (e.parts !== undefined && (!Array.isArray(e.parts) || e.parts.some(function (h) { return typeof h !== "string" || !HASH.test(h); }))) throw new Error(bad);
    });
  }
  function hex(b) { var s = ""; for (var i = 0; i < b.length; i++) s += (b[i] < 16 ? "0" : "") + b[i].toString(16); return s; }
  async function partHash(src, ids) { return hex(new Uint8Array(await (root.crypto || globalThis.crypto).subtle.digest("SHA-256", TE.encode(canon({ src: src, ids: ids }))))); }
  // {src: {ids, dest?, base?}} -> {archived (for the map: ARCHIVED_MAX ids inline, the rest listed by hash), parts: [{src, ids, hash}]}.
  async function splitArchived(archived) {
    var out = {}, parts = [];
    var srcs = Object.keys(archived || {}).filter(function (k) { return ARCH_SRC.indexOf(k) >= 0; });
    for (var i = 0; i < srcs.length; i++) {
      var src = srcs[i], e = archived[src], ids = (e && Array.isArray(e.ids)) ? e.ids : [];
      // Round 3 review: past one item, ids are chunked oldest first (the dashboard lists them newest first), so the
      // older parts and their hashes stay the same as files are archived; only the newest part changes.
      if (ids.length > ARCHIVED_MAX) ids = ids.slice().reverse();
      var o = Object.assign({}, e, { ids: ids.slice(0, ARCHIVED_MAX) }); delete o.parts;
      if (ids.length > ARCHIVED_MAX) {
        o.parts = [];
        for (var at = ARCHIVED_MAX; at < ids.length; at += ARCHIVED_MAX) {
          var chunk = ids.slice(at, at + ARCHIVED_MAX), h = await partHash(src, chunk);
          o.parts.push(h); parts.push({ src: src, ids: chunk, hash: h });
        }
      }
      out[src] = o;
    }
    return { archived: out, parts: parts };
  }
  function partAad(companyId) { return TE.encode(TAG + "|archived|" + companyId); }
  async function makeArchivedPart(part, companyId, scannerSealJwk) {
    var box = await C.seal(scannerSealJwk, TE.encode(JSON.stringify({ src: part.src, ids: part.ids })), partAad(companyId), { version: MAP_SEAL_VERSION });
    return { v: 1, epk: C.b64(box.epk), iv: C.b64(box.iv), ct: C.b64(box.ct) };
  }
  // The archived ids of the parts whose hash the signed map lists: {src: [ids]}. Parts that do not open or are not
  // listed are left out (the scanner may then suggest those files again; the dashboard still hides them).
  async function openArchivedParts(doc, envelopes, sealPrivateKey, opts) {
    opts = opts || {};
    var out = {}, listed = {};
    if (!doc || doc.v !== 2 || !plain(doc.archived)) return out;
    Object.keys(doc.archived).forEach(function (src) { (doc.archived[src].parts || []).forEach(function (h) { listed[src + "|" + h] = true; }); });
    if (!Object.keys(listed).length) return out;
    for (var i = 0; i < (envelopes || []).length; i++) {
      var env = envelopes[i], part;
      try {
        if (!env || env.v !== 1) continue;
        var bytes = await C.openSealed(sealPrivateKey, { epk: C.unb64(env.epk), iv: C.unb64(env.iv), ct: C.unb64(env.ct) }, partAad(opts.companyId), opts.sealPublicJwk ? { publicJwk: opts.sealPublicJwk } : undefined);
        part = JSON.parse(TD.decode(bytes));
      } catch (e) { continue; }
      if (!part || ARCH_SRC.indexOf(part.src) < 0 || !Array.isArray(part.ids) || part.ids.some(function (id) { return typeof id !== "string"; })) continue;
      if (!listed[part.src + "|" + (await partHash(part.src, part.ids))]) continue;
      Array.prototype.push.apply(out[part.src] = out[part.src] || [], part.ids);
    }
    return out;
  }
  function goodBase(b) { return typeof b === "string" && b.length > 0 && b.length <= 255 && b.indexOf("/") < 0 && b !== "." && b !== ".."; }
  // What the scanner's scan model uses for one storage: {archivedKeys: {id: true}, archiveDir}.
  // Review fixes 2: the dashboard names the archive folder below its own root folder (e.base, e.g. "CleanByte test
  // folder"); the scanner's paths are below its root (scannerRoot: CB_ROOT_FOLDER name, or the CB_DROPBOX_ROOT path).
  // Same root folder: the same path. Whole storage (no root): the folder sits below the dashboard's root folder. Any
  // other root: it cannot be placed, so only the archived ids count.
  function archivedOpts(doc, src, scannerRoot, extra) {
    var e = doc && doc.v === 2 && plain(doc.archived) && plain(doc.archived[src]) ? doc.archived[src] : null, keys = {};
    if (e && Array.isArray(e.ids)) e.ids.forEach(function (id) { keys[id] = true; });
    if (e && extra && Array.isArray(extra[src])) extra[src].forEach(function (id) { keys[id] = true; });   // verified parts
    var dir = e && goodDir(e.dest) ? e.dest : undefined;
    if (dir && e.base !== undefined && scannerRoot !== undefined) {
      var leaf = String(scannerRoot || "").split("/").filter(Boolean).pop() || "";
      dir = !leaf ? (goodBase(e.base) ? e.base + "/" + dir : undefined) : leaf === e.base ? dir : undefined;
    }
    return { archivedKeys: keys, archiveDir: dir };
  }
  // Throws a plain-English error for a doc that is not a valid scanner map.
  function check(doc) {
    if (!doc || typeof doc !== "object" || (doc.v !== 1 && doc.v !== 2)) throw new Error("The scanner map is not in a known format.");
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
    if (doc.v === 2) { checkRecords(doc.records); checkPeriods(doc.periods); if (doc.archived !== undefined) checkArchived(doc.archived); }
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
    // Sealed as v2 since 2026-12-09: every cloud scanner runs the 2026-12-07 shared code (image 8014107), which
    // opens v2 maps. Older scanner images cannot open a v2 map: redeploy them first.
    var box = await C.seal(scannerSealJwk, inner, sealAad(d.companyId), { version: MAP_SEAL_VERSION });
    return { v: 1, epk: C.b64(box.epk), iv: C.b64(box.iv), ct: C.b64(box.ct) };
  }

  var MAP_SEAL_VERSION = 2;
  // opts = {companyId, adminFingerprint, minCounter, sealPublicJwk?}. Returns the checked doc. Throws CBLockError
  // (plain English). sealPublicJwk: the scanner's own public seal key, needed to open a v2 sealed map with a
  // non-extractable private key (cbcrypto openSealed).
  async function openOwnerMap(envelope, sealPrivateKey, opts) {
    opts = opts || {};
    if (!envelope || envelope.v !== 1 || typeof envelope.ct !== "string") throw fail("There is no scanner map yet. Ask an Admin to set up the scanner map.");
    var inner;
    try {
      var bytes = await C.openSealed(sealPrivateKey, { epk: C.unb64(envelope.epk), iv: C.unb64(envelope.iv), ct: C.unb64(envelope.ct) }, sealAad(opts.companyId), opts.sealPublicJwk ? { publicJwk: opts.sealPublicJwk } : undefined);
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

  // What the scanner's records rules use (always copies): confirmed folders and periods from a v2 map; a v1 map
  // gives no confirmed folders (the guesses protect) and the default periods.
  function recordsOpts(doc) {
    var v2 = doc && doc.v === 2;
    return { maps: v2 ? JSON.parse(JSON.stringify(doc.records)) : {},
      periods: v2 ? { accounting: doc.periods.accounting, tax: doc.periods.tax, vat: doc.periods.vat } : Object.assign({}, RC().DEFAULT_PERIODS) };
  }

  var api = { archivedOpts: archivedOpts, ARCHIVED_MAX: ARCHIVED_MAX, splitArchived: splitArchived, makeArchivedPart: makeArchivedPart, openArchivedParts: openArchivedParts, makeOwnerMap: makeOwnerMap, openOwnerMap: openOwnerMap, check: check, scanMap: scanMap, recordsOpts: recordsOpts, canon: canon, normFpr: normFpr, TAG: TAG };
  if (node) module.exports = api; else root.CBScannerMap = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
