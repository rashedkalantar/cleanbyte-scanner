// Test fakes for the scanner (no network): keys, an Admin-signed map, a fake CleanByte server (fetch) and a fake Google.
"use strict";
const C = require("../shared/cbcrypto.js");
const K = require("../shared/keyring.js");
const M = require("../shared/scannermap.js");

const TE = new TextEncoder(), TD = new TextDecoder();
const CO = "co-1", SCANNER = "sc-1";
const GROUPS = ["company", "dept:finance", "dept:hr", "dept:unassigned", "dept:former", "dept:shared"];

async function world() {
  const w = { companyId: CO, scannerId: SCANNER, keys: {} };
  for (const g of GROUPS) { const kp = await C.newKeyPair(); w.keys[g] = [{ version: 1, jwk: kp.publicJwk, priv: kp.privateKey }]; }
  w.admin = await C.newSigningPair();
  w.adminFpr = await C.fingerprint(w.admin.publicJwk);
  w.seal = await C.newKeyPair();
  w.sign = await C.newSigningPair();
  return w;
}
async function rotate(w, scope) {
  const kp = await C.newKeyPair(), list = w.keys[scope];
  list.push({ version: list[list.length - 1].version + 1, jwk: kp.publicJwk, priv: kp.privateKey });
}
function newest(w, scope) { const l = w.keys[scope]; return l[l.length - 1]; }

async function mapDoc(w, o) {
  o = o || {};
  const keys = {};
  for (const g of GROUPS) { const k = (o.versions && o.versions[g]) ? w.keys[g].find((x) => x.version === o.versions[g]) : w.keys[g][0]; keys[g] = { version: k.version, fingerprint: await C.fingerprint(k.jwk) }; }
  const doc = { v: 1, companyId: o.companyId || CO, counter: o.counter || 1, issuedAt: 1, adminId: "admin-1",
    owners: { "alice@co.example": "finance", "bob@co.example": "hr" }, left: [], sharedDriveIds: ["sd1"], keys };
  if (o.noDrives) delete doc.sharedDriveIds;   // no list: every shared drive the admin account can see
  // Map v2: confirmed record folders and keeping periods.
  if (o.records || o.periods) { doc.v = 2; doc.records = o.records || {}; doc.periods = o.periods || { accounting: 10, tax: 7, vat: 5 }; }
  // Task 7 review fix 3: files CleanByte archived (ids per storage) and the company's chosen archive folder.
  if (o.archived) { doc.v = 2; doc.records = doc.records || {}; doc.periods = doc.periods || { accounting: 10, tax: 7, vat: 5 }; doc.archived = o.archived; }
  return doc;
}
async function envelope(w, o) {
  const admin = (o && o.admin) || w.admin;
  return M.makeOwnerMap(await mapDoc(w, o), { privateKey: admin.privateKey, signJwk: admin.publicJwk }, w.seal.publicJwk);
}

// A fake CleanByte server, used through fetch. Mirrors scanner_put's checks (newest key, version rule, sizes).
function server(w) {
  const s = { rows: {}, bodies: [], puts: [], usage: [], map: null, keyCalls: 0, script: [], badKey: {} };
  s.fetch = async (url, init) => {
    s.bodies.push(init.body);
    const body = JSON.parse(init.body), fn = url.split("/rpc/")[1];
    const reply = (status, data) => ({ status, text: async () => JSON.stringify(data) });
    if (s.script.length) { const r = s.script.shift(); if (r) return typeof r === "function" ? r() : reply(r.status, r.data); }
    if (fn === "scanner_keys") {
      s.keyCalls++;
      const pub = (g) => s.badKey[g] || newest(w, g).jwk;
      return reply(200, { company_id: CO, scanner_id: SCANNER, company: { version: newest(w, "company").version, public_jwk: pub("company") },
        depts: GROUPS.filter((g) => g !== "company").map((g) => ({ scope: g, version: newest(w, g).version, public_jwk: pub(g) })), owner_map: s.map, owner_map_parts: (s.parts || []).map((p, i) => ({ idx: i, hash: p.hash })), owner_map_at: null,
        versions: Object.fromEntries(Object.values(s.rows).map((r) => [r.name, r.version])) });
    }
    if (fn === "scanner_put") {
      const items = body.p_items;
      s.puts.push(items);
      if (s.refuse) { const r = s.refuse(items); if (r) return reply(200, r); }
      for (let i = 0; i < items.length; i++) {
        const it = items[i], old = s.rows[it.scope + "|" + it.name];
        if (it.key_version !== newest(w, it.scope).version) return reply(200, { ok: false, code: "PT422", error: "scanner_item_refused", hint: "Item " + (i + 1) + ": not locked with the newest key of this scope." });
        if (it.version !== (old ? old.version + 1 : 1)) return reply(200, { ok: false, code: "PT409", error: "version_conflict", hint: "Item " + (i + 1) + ": version must be " + (old ? old.version + 1 : 1) + ". Read the newest version and try again." });
        if (typeof it.sig !== "string" || it.signer !== SCANNER) return reply(200, { ok: false, code: "PT422", error: "scanner_item_refused", hint: "Item " + (i + 1) + ": signature missing." });
      }
      for (const it of items) s.rows[it.scope + "|" + it.name] = it;
      return reply(200, { ok: true, saved: items.length });
    }
    if (fn === "scanner_map_parts") {
      // 0033: one part a page here, so the scanner's paging is exercised.
      s.partCalls = (s.partCalls || []).concat([body.p_from]);
      const list = (s.parts || []).map((p, i) => ({ idx: i, hash: p.hash, blob: p.blob })).filter((p) => p.idx >= body.p_from);
      return reply(200, { parts: list.slice(0, 1), next: list.length > 1 ? list[1].idx : null });
    }
    if (fn === "scanner_usage") {
      s.usage.push({ token: body.p_token, bytes: body.p_bytes, sources: body.p_sources });
      if (s.usageFails) return reply(500, {});
      return reply(200, { ok: true });
    }
    return reply(404, {});
  };
  return s;
}

// Open a row like a reader would: check the scanner's signature, then unlock with the department key.
async function openRow(w, row, signJwk) {
  const bytes = TE.encode([CO, row.scope, row.name, row.version, row.key_version, ""].join("|") + K.canon(row.blob));
  if (!(await C.verify(signJwk || w.sign.publicJwk, bytes, C.unb64(row.sig)))) throw new Error("bad signature on " + row.name);
  const key = w.keys[row.scope].find((k) => k.version === row.key_version);
  const aad = (...a) => TE.encode(a.join("|"));
  const dec = (b) => Object.fromEntries(Object.entries(b).map(([k, v]) => [k, C.unb64(v)]));
  const raw = await C.openSealed(key.priv, dec(row.blob.k), aad(CO, row.scope, row.name, row.key_version, "key"));
  const ik = await globalThis.crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
  return JSON.parse(TD.decode(await C.unlock(ik, { iv: C.unb64(row.blob.iv), ct: C.unb64(row.blob.ct) }, aad(CO, row.scope, row.name, row.key_version))));
}

const D = "2026-11-20T10:00:00.000Z";
function f(id, name, owner, o) {
  return Object.assign({ id, name, mimeType: "application/pdf", size: "1000", md5Checksum: "m-" + id, createdTime: D, modifiedTime: D,
    owners: [{ displayName: owner.split("@")[0] + " Person", emailAddress: owner }], permissions: [], webViewLink: "https://drive.example/" + id, parents: ["root1"] }, o || {});
}
function driveFiles() {
  return [
    f("a1", "Invoice 2025.pdf", "alice@co.example", { md5Checksum: "same", parents: ["fin1"] }),
    f("a2", "Invoice 2025 (1).pdf", "bob@co.example", { md5Checksum: "same", createdTime: "2026-11-22T10:00:00.000Z" }),
    f("a3", "notes.tmp", "alice@co.example", { size: "50", mimeType: "text/plain" }),
    f("a4", "empty.txt", "carol@co.example", { size: "0", mimeType: "text/plain" }),
    f("a5", "old report.docx", "dave@co.example", { modifiedTime: "2019-01-01T00:00:00.000Z", createdTime: "2019-01-01T00:00:00.000Z" }),
    f("a6", "Big video.mp4", "erin@co.example", { size: "30000000", mimeType: "video/mp4", driveId: "sd1" })
  ];
}

// A fake Google with the same methods as src/google.js. pending: {who: [changes]}; files are filtered by owner for listOwned.
function google(o) {
  const g = { files: driveFiles(), folders: [{ id: "fin1", name: "Finance stuff", parents: ["root1"], mimeType: "application/vnd.google-apps.folder", owners: [{ emailAddress: "alice@co.example" }] }],
    dirUsers: [{ email: "admin@co.example" }, { email: "alice@co.example" }, { email: "bob@co.example" }, { email: "carol@co.example" }, { email: "erin@co.example" },
      { email: "dave@co.example", suspended: true }], pending: {}, tokens: {}, expired: false, calls: [], fail: {} };
  Object.assign(g, o || {});
  const copy = (l) => l.map((x) => Object.assign({}, x));
  const owner = (x) => x.owners && x.owners[0] && x.owners[0].emailAddress;
  // fail["listOwned:carol@co.example"] = {code: 403}: that call throws like Google would.
  // failOnce[key] = {...}: only the next call throws.
  const maybeFail = (key) => {
    const e = g.fail[key] || (g.failOnce && g.failOnce[key]);
    if (g.failOnce && g.failOnce[key]) delete g.failOnce[key];
    if (e) throw Object.assign(new Error("Google error"), e);
  };
  return Object.assign(g, {
    async users() { g.calls.push("users"); return g.dirUsers.map((u) => ({ email: u.email, suspended: !!u.suspended, deleted: !!u.deleted })); },
    async findRoot(name) { g.calls.push("findRoot"); return name === "CleanByte test folder" ? { root: { id: "root1", name }, sameName: 1 } : null; },
    async listTree() { g.calls.push("listTree"); return { folders: copy(g.folders), files: copy(g.files) }; },
    async listOwned(who) { g.calls.push("listOwned:" + who); maybeFail("listOwned:" + who); return { folders: copy(g.folders.filter((f) => owner(f) === who)), files: copy(g.files.filter((f) => !f.driveId && owner(f) === who)) }; },
    async listSharedDrives(ids) { g.calls.push("listSharedDrives:" + (ids || []).join(",")); maybeFail("listSharedDrives"); return { folders: [], files: copy(g.files.filter((f) => f.driveId && (ids || []).indexOf(f.driveId) >= 0)) }; },
    async listAllSharedDrives() { g.calls.push("listAllSharedDrives"); maybeFail("listSharedDrives"); return { folders: [], files: copy(g.files.filter((f) => f.driveId)) }; },
    async startPageToken(who) { g.calls.push("start:" + who); maybeFail("start:" + who); g.tokens[who] = (g.tokens[who] || 0) + 1; return who + "#" + g.tokens[who]; },
    async changes(who, token) {
      g.calls.push("changes:" + who + ":" + token);
      maybeFail("changes:" + who);
      if (g.expired) { const e = new Error("expired"); e.expiredToken = true; throw e; }
      const out = g.pending[who] || []; g.pending[who] = []; g.tokens[who] = (g.tokens[who] || 0) + 1;
      return { changes: out, newStartPageToken: who + "#" + g.tokens[who] };
    }
  });
}

// A fake Dropbox with the same methods as src/dropbox.js (Drive-shaped entries; folder ids are lower-case paths).
// pending: [changes] returned by the next changes() call; expired: next changes() throws like a Dropbox reset.
function dropbox(o) {
  const FOLDER = "application/vnd.google-apps.folder";
  const d = { files: [], folders: [], email: "boss@co.example", pending: [], cursor: 0, expired: false, calls: [], fail: {} };
  Object.assign(d, o || {});
  const copy = (l) => l.map((x) => Object.assign({}, x));
  const maybeFail = (key) => { if (d.fail[key]) throw Object.assign(new Error("Dropbox error"), d.fail[key]); };
  return Object.assign(d, {
    async users() { d.calls.push("users"); maybeFail("users"); return [{ email: d.email, suspended: false, deleted: false }]; },
    async findRoot(path) { d.calls.push("findRoot"); maybeFail("findRoot"); if (path === "") return { root: { id: "dropbox-root", name: "Dropbox" }, sameName: 1 }; return d.rootFolder ? { root: d.rootFolder, sameName: 1 } : null; },
    async listTree() { d.calls.push("listTree"); maybeFail("listTree"); return { folders: copy(d.folders), files: copy(d.files) }; },
    async startPageToken() { d.calls.push("start"); maybeFail("start"); d.cursor++; return "dbx#" + d.cursor; },
    async changes(who, cursor) {
      d.calls.push("changes:" + cursor); maybeFail("changes");
      if (d.expired) { const e = new Error("expired"); e.expiredToken = true; throw e; }
      const out = d.pending; d.pending = []; d.cursor++;
      return { changes: out, newStartPageToken: "dbx#" + d.cursor };
    },
    async sharedLinkIds() { d.calls.push("sharedLinkIds"); return new Set(); },
    FOLDER
  });
}

function config(w) {
  return { companyId: CO, token: "x".repeat(43), signKey: w.sign.privateKey, sealKey: w.seal.privateKey, adminFpr: w.adminFpr, rootFolder: "CleanByte test folder", adminEmail: "admin@co.example" };
}

module.exports = { world, rotate, newest, mapDoc, envelope, server, openRow, google, dropbox, config, driveFiles, f, GROUPS, CO, SCANNER };
