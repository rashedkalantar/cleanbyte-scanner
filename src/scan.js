// One scanner run: read Google Drive (and, when CB_SOURCES includes it, Dropbox) file properties, work out findings
// with the shared scan model, lock and sign the results per department, and send only locked items to the CleanByte
// server. Sources run in the order google, dropbox; Dropbox is one account in one root folder (CB_DROPBOX_ROOT, empty =
// the whole Dropbox), placed in a department by the map like any owner email, with its state under "dropbox/" and its
// items named scan-dropbox/<dept scope>/<chunk> and scan-status-dropbox. What follows describes Google.
//
//   full   daily: lists the files each active person owns (read as that person) plus shared drives (read as the
//          admin: the drives listed in the map, or with no list every shared drive the admin account is a member of);
//          with CB_ROOT_FOLDER only that folder's subtree in the admin's Drive
//   check  every 5 minutes: reads each person's Drive changes list since the last run. A check never does a full pass:
//          with no state yet, or when the admin's changes token expired, it logs why and does nothing (the daily full
//          job builds the state); when one person's token expired it reads only that person's Drive again.
// One run at a time (lease.js). People whose Drive Google refuses are skipped (count logged). State is sharded
// (statefiles.js). Stray scan items of approved groups on the server are tombstoned.
// Each item is written at the server's current version + 1 (scanner_keys returns the versions); on a version
// conflict the versions are read again and the call is retried once. A meta chunk is compared without its time fields.
// The state keeps the version this scanner last wrote for each item; when the server's version differs (a browser
// "Scan again" or "Clear results" wrote on top), the item is written again even if its content did not change.
//
// Trust: the scanner map (owner -> department, people who left, approved key fingerprints) must be signed by the Admin
// whose signing-key fingerprint is in this scanner's own setup, and its counter may never go back. Public keys from the
// server are used only when their version and fingerprint match the map; items of a group without an approved key are
// held back (and sent on a later run), never locked to an unapproved key.
//
// The item format is exactly what the dashboard's deptscan.js writes, so dashboards read scanner results unchanged:
//   scan-google/<dept scope>/<b:bits>  {v:1, files, findings}
//   scan-google/<dept scope>/meta      {v:1, when, folder, folders, sameName, ms, totals, leaves}
//   scan-status-google (company)       {v:1, source, by, folder, checkedAt, groups, lastFull, changes}  numbers only
//                                      (groups carry audit numbers per group: scanmodel.statusOf)
// Records (part 3): files carry pids (ancestor folder ids); a v2 map brings the confirmed record folders and keeping
// periods, so records still inside their keeping period are never counted as waste nor put in a delete-type plan.
// each inside the vault box {v: "<json text>" | null (removed), at}, locked with keyring.writeItem.
"use strict";
const nodeCrypto = require("crypto");
const C = require("../shared/cbcrypto.js");
const K = require("../shared/keyring.js");
const S = require("../shared/scanmodel.js");
const M = require("../shared/scannermap.js");
const { ScannerError, googleError, dropboxError, serverError } = require("./errors");
const { batches, LIMITS } = require("./supabase");
const { loadState, saveState } = require("./statefiles");
const leases = require("./lease");

const FOLDER = "application/vnd.google-apps.folder";
// dp (Dropbox display path) and rev (Dropbox revision) are kept for the dashboard's Dropbox undo; Google files have neither.
const KEEP = ["id", "name", "mimeType", "size", "md5Checksum", "createdTime", "modifiedTime", "viewedByMeTime", "owners", "driveId", "shared", "permissions", "webViewLink", "parents", "dp", "rev"];
const NOT_APPROVED = "New key not yet approved; ask an Admin to refresh the scanner map";

function hashOf(text) { return nodeCrypto.createHash("sha256").update(text).digest("hex"); }
// The scope of one of this source's item names (null for any other source's or any other item).
function scopeOfName(name, source) {
  const src = source || "google";
  const m = /^scan-(google|dropbox)\/(dept:[^/]+)\/[^/]+$/.exec(name);
  if (m) return m[1] === src ? m[2] : null;
  return name === "scan-status-" + src ? "company" : null;
}

function slimFile(f, path) {
  const o = {};
  for (const k of KEEP) if (f[k] !== undefined && f[k] !== null) o[k] = f[k];
  o.mimeType = o.mimeType || "";
  if (o.owners) o.owners = o.owners.map((x) => ({ displayName: x.displayName || "", emailAddress: x.emailAddress || "" }));
  if (o.permissions) o.permissions = o.permissions.map((x) => ({ type: x.type, role: x.role }));
  o.path = path;
  return o;
}
function ownerOf(f) { const o = f && f.owners && f.owners[0]; return o && o.emailAddress ? String(o.emailAddress).toLowerCase() : ""; }
function folderRec(f) { return { name: f.name || "", parents: f.parents || [], driveId: f.driveId || "", owner: ownerOf(f) }; }

// Path like the browser's scan: "<root name> / sub / sub" (root mode) or "My Drive / ..." / "Shared drive / ...".
// Returns null when the file is not inside the root folder.
function pathOf(parents, driveId, folders, root) {
  const names = [];
  let p = parents && parents[0], depth = 0;
  while (p && depth++ < 200) {
    if (root && p === root.id) return [root.name].concat(names).join(" / ");
    const f = folders[p];
    if (!f) break;
    names.unshift(f.name);
    p = f.parents && f.parents[0];
  }
  if (root) return null;
  return [driveId ? "Shared drive" : "My Drive"].concat(names).join(" / ");
}

// Rule R1 (part 3): the ancestor folder ids of a file, nearest first, up to and including the root (scan folder) or the
// top folder (My Drive or the shared drive), the same walk as pathOf. Record confirmations are kept per folder id.
function pidsOf(parents, folders, root) {
  const ids = [];
  let p = parents && parents[0], depth = 0;
  while (p && depth++ < 200) {
    ids.push(p);
    if (root && p === root.id) break;
    const f = folders[p];
    if (!f) break;
    p = f.parents && f.parents[0];
  }
  return ids;
}

// Which public keys may be used: only those matching the Admin-signed map (version and fingerprint).
async function approveKeys(keys, doc, companyId) {
  const list = [];
  if (keys.company) list.push({ scope: "company", version: keys.company.version, jwk: keys.company.public_jwk });
  for (const d of keys.depts || []) list.push({ scope: d.scope, version: d.version, jwk: d.public_jwk });
  const approved = {}, notes = {};
  for (const k of list) {
    const want = doc.keys[k.scope];
    if (!want) continue;
    const jwk = k.jwk;
    if (!jwk || jwk.kty !== "EC" || jwk.crv !== "P-256" || typeof jwk.x !== "string" || typeof jwk.y !== "string") { notes[k.scope] = "The server's key for this group is not a valid public key"; continue; }
    const fp = await C.fingerprint(jwk);
    if (k.version === want.version && M.normFpr(fp) === M.normFpr(want.fingerprint)) {
      approved[k.scope] = { scope: k.scope, version: k.version, companyId, publicJwk: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y } };
    } else if (k.version > want.version) notes[k.scope] = NOT_APPROVED;
    else notes[k.scope] = "The server's key for this group does not match the key the Admin approved; it is not used";
  }
  return { approved, notes };
}

async function google_(what, fn) {
  try { return await fn(); }
  catch (e) {
    if (e instanceof ScannerError || e.expiredToken) throw e;
    throw googleError("Google refused or failed while " + what + (e.code ? " (" + e.code + ")" : "") + ".");
  }
}

// Streams of Drive changes. Root-folder mode (CleanByte's own tests): one stream, the admin's Drive, limited to the
// folder's subtree. Otherwise: one stream per active person (files they own) and the admin's stream also carries
// shared drives. A stream only adds or removes what belongs to it, so the same file seen by several people is
// counted once, under its owner.
function belongs(who, admin, rootMode, f, drives) {
  if (rootMode) return true;
  if (f.driveId) return who === admin && (!drives || drives.has(f.driveId));
  return ownerOf(f) === who;
}
// Google errors: the reason sits in e.errors[0].reason (googleapis) or e.response.data.error.errors[0].reason.
function reasonOf(e) {
  const list = e.errors || (e.response && e.response.data && e.response.data.error && e.response.data.error.errors) || [];
  return (list[0] && list[0].reason) || "";
}
function codeOf(e) { return Number(e.code || (e.response && e.response.status) || 0); }
const RATE = /rateLimitExceeded|userRateLimitExceeded|backendError|internalError/;
// Worth trying again: too many requests, Google's own server errors, rate-limit 403s, network errors.
function isTransient(e) {
  const c = codeOf(e);
  return c === 429 || c >= 500 || (c === 403 && RATE.test(reasonOf(e))) || (!c && /ECONNRESET|ETIMEDOUT|EAI_AGAIN|socket hang up/i.test(e.message || ""));
}
// This person's Drive cannot be read at all: no Drive licence, Drive turned off, account not ready, not found.
function isUnavailable(e) {
  const c = codeOf(e);
  return (c === 400 || c === 401 || c === 403 || c === 404) && !isTransient(e);
}

// A person's own Drive (not the admin): when their Drive is unavailable, that person is skipped for this run and the
// rest goes on (returns null). Transient errors are retried (3 tries); if they persist the run stops (exit 3).
async function person_(ctx, who, what, fn) {
  if (who === ctx.admin) return google_(what, fn);
  for (let attempt = 0; ; attempt++) {
    try { return await fn(); }
    catch (e) {
      if (e instanceof ScannerError || e.expiredToken) throw e;
      if (isTransient(e) && attempt < 2) { await ctx.sleep(2000 * Math.pow(2, attempt)); continue; }
      if (isUnavailable(e)) { ctx.skipped.add(who); return null; }
      throw googleError("Google refused or failed while " + what + (codeOf(e) ? " (" + codeOf(e) + ")" : "") + ".");
    }
  }
}
function keepFilesOf(prev, files, owners) {
  if (!prev || !prev.files) return;
  for (const id of Object.keys(prev.files)) {
    const f = prev.files[id];
    if (!files[id] && !f.driveId && owners.has(ownerOf(f))) files[id] = f;
  }
}
function finishPaths(folders, files, root) {
  if (root) for (const id of Object.keys(folders)) if (pathOf([id], "", folders, root) === null) delete folders[id];
  for (const id of Object.keys(files)) {
    const p = pathOf(files[id].parents, files[id].driveId, folders, root);
    if (p === null) delete files[id]; else if (p !== files[id].path) files[id] = Object.assign({}, files[id], { path: p });
  }
}

// people: {active: [emails], suspended: Set}. Returns {tokens, root, sameName, folders, files, nFolders}.
async function readFull(google, config, people, prev, log, ctx) {
  const admin = config.adminEmail, folders = {}, raw = [], tokens = {};
  let root = null, sameName = 1;
  if (config.rootFolder) {
    tokens[admin] = await google_("starting the changes list", () => google.startPageToken(admin));
    const r = await google_("finding the scan folder", () => google.findRoot(config.rootFolder));
    if (!r) throw googleError("No folder with the scan folder name (CB_ROOT_FOLDER) was found in the admin's Google Drive.");
    root = r.root; sameName = r.sameName;
    const tree = await google_("listing the scan folder", () => google.listTree(root.id));
    tree.folders.forEach((f) => { folders[f.id] = folderRec(f); }); raw.push(...tree.files);
  } else {
    const streams = people.active.indexOf(admin) >= 0 ? people.active : people.active.concat([admin]);
    for (const who of streams) {
      await ctx.touch();
      const tk = await person_(ctx, who, "starting the changes list", () => google.startPageToken(who));
      if (tk) tokens[who] = tk;
    }
    for (const who of people.active) {
      if (ctx.skipped.has(who)) continue;
      await ctx.touch();
      const t = await person_(ctx, who, "listing a person's Drive", () => google.listOwned(who));
      if (!t) { delete tokens[who]; continue; }
      t.folders.forEach((f) => { folders[f.id] = folderRec(f); });
      raw.push(...t.files.filter((f) => !f.driveId && ownerOf(f) === who));
    }
    await ctx.touch();
    const sd = await google_("listing shared drives", () => people.drives ? google.listSharedDrives(Array.from(people.drives)) : google.listAllSharedDrives());
    sd.folders.forEach((f) => { folders[f.id] = folderRec(f); }); raw.push(...sd.files);
  }
  const files = {};
  for (const f of raw) {
    if (f.trashed) continue;
    const p = pathOf(f.parents, f.driveId, folders, root);
    if (p !== null) files[f.id] = slimFile(f, p);
  }
  // Suspended people (who cannot be read as themselves) and people skipped this run keep their files as last seen.
  if (!root) keepFilesOf(prev, files, new Set([...people.suspended, ...ctx.skipped]));
  const nFolders = Object.keys(folders).length + (root ? 1 : 0);
  log("Full pass: " + Object.keys(files).length + " files in " + nFolders + " folders.");
  return { tokens, root, sameName, folders, files, nFolders };
}

async function readChanges(google, config, people, prev, log, ctx) {
  const admin = config.adminEmail, root = prev.root, rootMode = !!root;
  const folders = Object.assign({}, prev.folders), files = Object.assign({}, prev.files), tokens = {};
  const streams = rootMode ? [admin] : (people.active.indexOf(admin) >= 0 ? people.active : people.active.concat([admin]));
  let n = 0;
  const upserts = [];
  // Someone new, back after being skipped, or whose changes token expired: start their stream and read what they own
  // now. What they owned before and no longer own is dropped (their list is the whole truth for their files).
  async function reread(who) {
    const tk = await person_(ctx, who, "starting the changes list", () => google.startPageToken(who));
    if (!tk) return;
    if (!rootMode && people.active.indexOf(who) >= 0) {
      const t = await person_(ctx, who, "listing a person's Drive", () => google.listOwned(who));
      if (!t) return;
      for (const id of Object.keys(files)) if (!files[id].driveId && ownerOf(files[id]) === who) delete files[id];
      t.folders.forEach((f) => { folders[f.id] = folderRec(f); });
      t.files.forEach((f) => { if (!f.driveId && ownerOf(f) === who) upserts.push(f); });
    }
    tokens[who] = tk;
  }
  for (const who of streams) {
    await ctx.touch();
    if (!prev.tokens[who]) { await reread(who); continue; }
    let res;
    try { res = await person_(ctx, who, "reading the changes list", () => google.changes(who, prev.tokens[who])); }
    catch (e) {
      // The admin's stream carries the scan folder and shared drives: only a full pass can rebuild those.
      if (!e.expiredToken || rootMode || who === admin) throw e;
      log("One person's Drive changes token expired: reading that person's Drive again.");
      await reread(who);
      continue;
    }
    if (!res) { tokens[who] = prev.tokens[who]; continue; }   // skipped: try again next run from the same point
    tokens[who] = res.newStartPageToken;
    for (const c of res.changes) {
      n++;
      const f = c.file, gone = c.removed || !f || f.trashed;
      if (gone) {
        const fo = folders[c.fileId], fi = files[c.fileId];
        if (fo && (rootMode || (f && f.trashed) || fo.owner === who)) delete folders[c.fileId];
        if (fi && (rootMode || (f && f.trashed) || belongs(who, admin, false, fi, null))) delete files[c.fileId];
      } else if (f.mimeType === FOLDER) folders[f.id] = folderRec(f);
      else if (belongs(who, admin, rootMode, f, people.drives)) upserts.push(f);
      else if (f.driveId && files[f.id] && who === admin) delete files[f.id];   // moved to a drive not in the map
    }
  }
  finishPaths(folders, files, root);
  for (const f of upserts) {
    const p = pathOf(f.parents, f.driveId, folders, root);
    if (p === null) delete files[f.id]; else files[f.id] = slimFile(f, p);
  }
  log("Check: " + n + " changes from Google in " + streams.length + " stream(s).");
  return { tokens, root, sameName: prev.sameName, folders, files, nFolders: Object.keys(folders).length + (root ? 1 : 0) };
}

// deps: {config, google, supabase, store, log, now, limits}; opts: {mode: "check" | "full"}.
async function run(deps, opts) {
  const { supabase, store } = deps;
  const log = deps.log || (() => {}), now = deps.now || Date.now, sleep = deps.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
  const mode = opts && opts.mode === "full" ? "full" : "check";
  let lease = null, timer = null, ledger = null;
  // The ledger (map counter, pacing) belongs to the lease holder: read after the lease is taken, saved only while
  // it is still held, so a run that waited or lost its lease never writes back an old copy.
  // The lease is checked (renewed at the generation we hold) right before the write, so a run that lost it never
  // writes back an old copy.
  const saveLedger = async () => {
    if (!lease || lease.lost || !ledger) return;
    try { await lease.renew(); } catch (e) { return; }
    if (supabase.history) ledger.calls = supabase.history();
    delete ledger.versions;
    await store.put("ledger.json", ledger);
  };
  const ttl = deps.leaseTtl || (mode === "check" ? leases.CHECK_TTL : leases.TTL);
  try {
    // One run at a time: a check finding a live lease does nothing; a full pass takes over a check's lease, and waits a
    // little for another full pass, then gives up.
    for (let attempt = 0; attempt < (mode === "full" ? 4 : 1) && !lease; attempt++) {
      if (attempt) await sleep(60000);
      lease = await leases.acquire(store, { mode, now, ttl, preempt: mode === "full" });
    }
    if (!lease) { log("Another scanner run is still working: this " + mode + " does nothing."); return { mode: "skipped" }; }
    ledger = (await store.get("ledger.json")) || { v: 1, counter: 0, calls: [] };
    // Pacing: calls of earlier runs count too (the server allows 60 per 10 minutes; we stay at 55).
    if (supabase.setHistory) supabase.setHistory(ledger.calls || []);
    timer = setInterval(() => { lease.touch().catch(() => {}); }, Math.min(5 * 60000, Math.floor(ttl / 3)));
    if (timer.unref) timer.unref();
    return await runInner(deps, opts, ledger, saveLedger, lease);
  } catch (e) {
    if (e instanceof leases.LeaseLost) { log(e.message); return { mode: "stopped" }; }
    throw e;
  } finally {
    if (timer) clearInterval(timer);
    try { await saveLedger(); }   // while the lease is still ours (not after release)
    finally { if (lease) await lease.release(); }
  }
}

// The saved state, the item names and the words of each source. Google's are exactly as before Dropbox came.
const WORD = { google: "Google", dropbox: "Dropbox" };
function rootNameOf(config, name) { return name === "dropbox" ? (config.dropboxRoot || "") : (config.rootFolder || ""); }
function waitForFull(log, why) {
  log(why + " This check does nothing; the daily full pass (the full job) builds the state, and checks resume after it.");
  return { mode: "check", waiting: "full", files: 0, sent: 0, withheld: [] };
}

// deps.sources: [{name: "google" | "dropbox", reader, store}] in the order google, dropbox (main.js). Without it the
// run is Google only, with deps.google and deps.store (as before). Keys, the Admin-signed map and its approval are read
// once per run; each source then reads, builds, sends and saves its own state. With several sources a source that fails
// is logged to the error log (deps.logError: stderr in main.js; its plain message) and the others still run; the summary carries the first failure's exit code. With one
// source its failure stops the run as before. Usage (billing) is reported once at the end, for the sources that finished.
async function runInner(deps, opts, ledger, saveLedger, lease) {
  const { config, supabase } = deps;
  const sources = deps.sources || [{ name: "google", reader: deps.google, store: deps.store }];
  const log = deps.log || (() => {}), now = deps.now || Date.now, limits = Object.assign({}, LIMITS, deps.limits || {});
  const t0 = now();
  const mode = opts && opts.mode === "full" ? "full" : "check";
  config.adminEmail = String(config.adminEmail || "").toLowerCase();
  const results = {}, passes = [];
  for (const src of sources) {
    const prev = await loadState(src.store), rootName = rootNameOf(config, src.name);
    if (mode !== "full" && (!prev || !prev.tokens || prev.rootName !== rootName)) {
      results[src.name] = waitForFull(log, src.name === "google" ? "No saved state from a full pass for this setup yet (or it could not be read)."
        : "No saved Dropbox state from a full pass for this setup yet (or it could not be read).");
      continue;
    }
    passes.push({ src, prev, rootName });
  }

  if (passes.length) {
    // 1. Keys, current item versions and the Admin-signed map (once for every source).
    const keys = await supabase.keys();
    if (!keys || keys.company_id !== config.companyId) throw serverError("The CleanByte server answered for a different company than this scanner's setup (CB_COMPANY_ID).");
    if (typeof keys.scanner_id !== "string" || !keys.scanner_id) throw serverError("The CleanByte server did not say which scanner this is.");
    let doc;
    try { doc = await M.openOwnerMap(keys.owner_map, config.sealKey, { companyId: config.companyId, adminFingerprint: config.adminFpr, minCounter: ledger.counter || 0, sealPublicJwk: config.sealPublicJwk }); }
    catch (e) { throw serverError(e.message); }
    if (doc.counter > (ledger.counter || 0)) { ledger.counter = doc.counter; await saveLedger(); }
    // No limits: archived ids past one item come in sealed parts the signed map lists by hash.
    // 0033: scanner_keys lists the parts' numbers and hashes; only parts whose hash the signed map lists are fetched,
    // a page at a time. A part that cannot be fetched is left out (those files may be suggested again; the dashboard
    // still hides them).
    const envs = [], listed = new Set();
    Object.values((doc && doc.archived) || {}).forEach((e) => ((e && e.parts) || []).forEach((h) => listed.add(h)));
    const want = (Array.isArray(keys.owner_map_parts) ? keys.owner_map_parts : []).filter((p) => p && Number.isInteger(p.idx) && listed.has(p.hash)).map((p) => p.idx).sort((a, b) => a - b);
    try {
      for (let i = 0; i < want.length;) {
        const page = await supabase.mapParts(want[i]);
        const got = page && Array.isArray(page.parts) ? page.parts.filter((p) => p && Number.isInteger(p.idx) && p.idx >= want[i]) : [];
        if (!got.length) break;
        for (const p of got) if (listed.has(p.hash)) envs.push(p.blob);
        const last = Math.max(...got.map((p) => p.idx));
        while (i < want.length && want[i] <= last) i++;
      }
    } catch (e) { log("Archived-file list part not read (" + (e && e.message ? e.message : "unknown problem") + "); those files may be suggested again."); }
    const archivedExtra = await M.openArchivedParts(doc, envs, config.sealKey, { companyId: config.companyId, sealPublicJwk: config.sealPublicJwk });
    const { approved, notes } = await approveKeys(keys, doc, config.companyId);
    const sh = { doc, archivedExtra, approved, notes, signer: { id: keys.scanner_id, privateKey: config.signKey }, serverVer: Object.assign({}, keys.versions || {}) };
    for (const p of passes) {
      try { results[p.src.name] = await sourcePass(deps, sh, p, { mode, t0, lease, limits, log, now }); }
      catch (e) {
        if (e instanceof leases.LeaseLost || sources.length === 1) throw e;
        (deps.logError || log)(WORD[p.src.name] + " part stopped: " + (e && e.message ? e.message : "unknown problem") + " The other sources still ran.");
        results[p.src.name] = { failed: true, exitCode: e instanceof ScannerError ? e.exitCode : 1 };
      }
    }
  }

  // 7. Billing (2026-12-07): after a full run only, report the total size of every file seen (all departments and all
  // sources that finished, together) and how many sources that is. Numbers only. One single attempt, raced against a
  // timeout (default 10 s): a failure or a hang is logged and never fails or holds up the run. It stays here, while the
  // lease is held, so the call is counted in this run's pacing ledger; the bound keeps it far inside the lease time.
  const done = sources.map((s) => results[s.name]).filter((r) => r && !r.failed && typeof r.bytes === "number");
  if (mode === "full" && done.length && typeof supabase.usage === "function") {
    const total = done.reduce((a, r) => a + r.bytes, 0);
    const limitMs = deps.usageTimeout || 10000;
    let timer = null;
    const timeout = new Promise((resolve) => { timer = setTimeout(() => resolve("timeout"), limitMs); });
    try {
      const r = await Promise.race([Promise.resolve().then(() => supabase.usage(total, done.length)), timeout]);
      if (r === "timeout") log("The data size for billing got no answer within " + Math.round(limitMs / 1000) + " s; the next full run reports it again.");
      else if (!r || r.ok !== true) log("The data size for billing was not accepted (" + ((r && r.error) || "no answer") + "); the next full run reports it again.");
    } catch (e) { log("The data size for billing could not be sent (" + (e && e.message ? e.message : String(e)) + "); the next full run reports it again."); }
    finally { clearTimeout(timer); }
  }
  for (const k of Object.keys(results)) delete results[k].bytes;
  if (sources.length === 1) return results[sources[0].name];
  const ok = sources.map((s) => results[s.name]).filter((r) => !r.failed);
  const failed = sources.filter((s) => results[s.name].failed);
  const summary = { mode, files: ok.reduce((a, r) => a + (r.files || 0), 0), sent: ok.reduce((a, r) => a + (r.sent || 0), 0),
    withheld: Array.from(new Set([].concat(...ok.map((r) => r.withheld || [])))).sort(), sources: results, failed: failed.map((s) => s.name) };
  if (failed.length) summary.exitCode = results[failed[0].name].exitCode;
  return summary;
}

// Dropbox calls: Dropbox's own errors (already plain, never with the token) and an expired cursor pass through; anything
// else becomes a plain Dropbox error (exit 3).
async function dropbox_(what, fn) {
  try { return await fn(); }
  catch (e) {
    if (e instanceof ScannerError || e.expiredToken) throw e;
    throw dropboxError("Dropbox refused or failed while " + what + (e.code ? " (" + e.code + ")" : "") + ".");
  }
}

// Dropbox, always one root folder (CB_DROPBOX_ROOT, empty = the whole Dropbox) of one account. The cursor is taken
// before the listing, so nothing changed during the listing is missed.
async function readFullDropbox(dbx, config, log) {
  const tokens = { account: await dropbox_("starting the changes list", () => dbx.startPageToken()) };
  const r = await dropbox_("finding the scan folder", () => dbx.findRoot(config.dropboxRoot || ""));
  if (!r) throw dropboxError("The Dropbox folder named in CB_DROPBOX_ROOT was not found (or is not a folder).");
  const root = r.root, folders = {}, files = {};
  const tree = await dropbox_("listing the Dropbox folder", () => dbx.listTree(root.id));
  tree.folders.forEach((f) => { folders[f.id] = folderRec(f); });
  for (const f of tree.files) { const p = pathOf(f.parents, "", folders, root); if (p !== null) files[f.id] = slimFile(f, p); }
  const nFolders = Object.keys(folders).length + 1;
  log("Dropbox full pass: " + Object.keys(files).length + " files in " + nFolders + " folders.");
  return { tokens, root, sameName: r.sameName, folders, files, nFolders };
}

// Dropbox reports a delete by path only (path_lower), while the state keeps files by Dropbox id: a path -> id index
// (from each file's dp) finds the file; a deleted folder removes every folder and file under that path.
async function readChangesDropbox(dbx, prev, log) {
  const root = prev.root, folders = Object.assign({}, prev.folders), files = Object.assign({}, prev.files);
  const res = await dropbox_("reading the changes list", () => dbx.changes("account", prev.tokens.account));
  const lower = (f) => String((f && f.dp) || "").toLowerCase();
  const under = (p, rp) => p === rp || p.indexOf(rp + "/") === 0;
  const byPath = new Map();
  for (const id of Object.keys(files)) if (files[id].dp) byPath.set(lower(files[id]), id);
  const upserts = new Map();
  let n = 0;
  for (const c of res.changes) {
    n++;
    if (c.removed || !c.file) {
      if (c.removedPath) {
        const rp = String(c.removedPath).toLowerCase(), id = byPath.get(rp);
        if (id && !folders[rp]) delete files[id];
        else {
          for (const fid of Object.keys(folders)) if (under(fid, rp)) delete folders[fid];
          for (const fid of Object.keys(files)) if (under(lower(files[fid]), rp)) delete files[fid];
        }
        for (const [uid, f] of upserts) if (under(lower(f), rp)) upserts.delete(uid);
      } else if (c.fileId) { delete folders[c.fileId]; delete files[c.fileId]; upserts.delete(c.fileId); }
    } else if (c.file.mimeType === FOLDER) folders[c.file.id] = folderRec(c.file);
    else upserts.set(c.file.id, c.file);
  }
  finishPaths(folders, files, root);
  for (const f of upserts.values()) {
    const p = pathOf(f.parents, "", folders, root);
    if (p === null) delete files[f.id]; else files[f.id] = slimFile(f, p);
  }
  log("Dropbox check: " + n + " changes from Dropbox.");
  return { tokens: { account: res.newStartPageToken }, root, sameName: prev.sameName, folders, files, nFolders: Object.keys(folders).length + 1 };
}

// One source: read, build with the shared scan model, lock, sign, send and save its state. Returns the summary plus
// bytes (all its files together) for the usage report.
async function sourcePass(deps, sh, p, o) {
  const { config, supabase } = deps;
  const { mode, t0, lease, limits, log, now } = o;
  const src = p.src.name, reader = p.src.reader, store = p.src.store, prev = p.prev, rootName = p.rootName;
  const { doc, approved, notes, signer } = sh;
  const prefix = "scan-" + src + "/", statusName = "scan-status-" + src;
  const scopeOf = (name) => scopeOfName(name, src);
  const left = new Set(doc.left.map((e) => String(e).toLowerCase()));

  // 2. Read: a full pass or the changes since the last run.
  let read;
  if (src === "google") {
    const google = reader;
    const users = await google_("reading the user directory", () => google.users());
    const suspended = new Set();
    const active = [];
    for (const u of users) {
      if (u.suspended || u.deleted) { left.add(u.email); if (u.suspended) suspended.add(u.email); }
      else if (u.email && active.indexOf(u.email) < 0) active.push(u.email);
    }
    active.sort();
    // Shared drives: the ones the map lists, or with no list every shared drive the admin account is a member of (null).
    const people = { active, suspended, drives: Array.isArray(doc.sharedDriveIds) ? new Set(doc.sharedDriveIds) : null };
    const ctx = { admin: config.adminEmail, skipped: new Set(), touch: () => lease.touch(), sleep: deps.sleep || ((ms) => new Promise((r) => setTimeout(r, ms))) };
    if (mode === "check") {
      try { read = await readChanges(google, config, people, prev, log, ctx); }
      catch (e) {
        if (!e.expiredToken) throw e;
        return waitForFull(log, "The Drive changes token of the admin account expired.");
      }
    } else read = await readFull(google, config, people, prev, log, ctx);
    if (ctx.skipped.size) log(ctx.skipped.size + " person(s) skipped: Google refused to read their Drive (for example no Drive licence). Their files stay as last seen.");
  } else {
    // Dropbox: one account, placed in a department by the map like any owner email.
    if (mode === "check") {
      try { read = await readChangesDropbox(reader, prev, log); }
      catch (e) {
        if (!e.expiredToken) throw e;
        return waitForFull(log, "The Dropbox changes cursor expired (Dropbox asked to start again).");
      }
    } else read = await readFullDropbox(reader, config, log);
    await lease.touch();
  }

  // 3. The shared scan model (always a fresh map object).
  const map = M.scanMap(doc); map.left = Array.from(left).sort();
  const files = read.files, fileList = Object.keys(files).map((id) => Object.assign({}, files[id], { pids: pidsOf(files[id].parents, read.folders, read.root) }));
  const sameRoot = prev && prev.rootName === rootName;
  const ms = mode === "full" ? now() - t0 : (prev && prev.ms) || 0;
  // Records (part 3): confirmed folders and keeping periods from a v2 map; a v1 map gives the guesses and default
  // periods. Each file uses the map of its own department, exactly as the dashboard does.
  const records = Object.assign(M.recordsOpts(doc), { groupOf: (f) => S.groupFor(f, map) });
  // Task 7 review fix 3: files CleanByte archived (stored ids) and the company's archive folder, from a v2 map.
  const arch = M.archivedOpts(doc, src, rootName || "", sh.archivedExtra);   // review fixes 2: the archive folder below the scanner's own root
  const st = S.build(fileList, map, { root: { name: rootName || (src === "google" ? "Google Drive" : "Dropbox") }, nFolders: read.nFolders, ms, sameName: read.sameName, now: t0, records, archivedKeys: arch.archivedKeys, archiveDir: arch.archiveDir }, sameRoot ? prev.leaves : undefined);

  // 4. What to send: items whose content changed (times excluded), items of groups whose key changed, removals.
  const pHashes = (prev && prev.hashes) || {}, pKeyVer = (prev && prev.keyVer) || {};
  const want = [], groupOf = {}, findingKeys = [];
  for (const g of Object.keys(st.scopes).sort()) {
    const sc = st.scopes[g];
    for (const c of sc.chunks) {
      const recs = c.files.map((r) => {
        const raw = files[r.id] || {}, out = Object.assign({}, r), e = ownerOf(raw);
        if (e) out.email = e;
        if (raw.driveId) out.drive = raw.driveId;
        groupOf[r.id] = g;
        return out;
      });
      c.findings.forEach((x) => findingKeys.push(x.cat + "|" + x.id));
      const name = prefix + g + "/" + c.n, text = JSON.stringify({ v: 1, files: recs, findings: c.findings });
      want.push({ scope: g, name, text, h: hashOf(text) });
    }
    // The meta chunk: compared without its time fields (when, ms), so a check with no change rewrites nothing.
    const core = { folder: rootName, folders: read.nFolders, sameName: read.sameName, totals: sc.totals, leaves: sc.leaves };
    const text = JSON.stringify({ v: 1, when: t0, folder: core.folder, folders: core.folders, sameName: core.sameName, ms, totals: core.totals, leaves: core.leaves });
    want.push({ scope: g, name: prefix + g + "/meta", text, h: hashOf(JSON.stringify(core)) });
  }
  const wanted = new Set(want.map((w) => w.name)), pTomb = (prev && prev.tombVer) || {};
  for (const name of Object.keys(pHashes)) {
    if (pHashes[name] === null || wanted.has(name) || name === statusName) continue;
    const scope = scopeOf(name);
    if (scope) { want.push({ scope, name, text: null, h: null, force: true }); wanted.add(name); }
  }
  // Any other scan item of this source of an approved group still on the server (state lost, an overlapping run, a
  // browser scan with another chunk layout): removed too, or the dashboard would count its files twice. Each only once
  // per version. Another source's items are never touched.
  for (const name of Object.keys(sh.serverVer)) {
    const scope = scopeOf(name);
    if (!scope || scope === "company" || !approved[scope] || wanted.has(name)) continue;
    if (pTomb[name] === sh.serverVer[name]) continue;
    want.push({ scope, name, text: null, h: null, force: true }); wanted.add(name);
  }
  // Status: counts only, written every run (last check time).
  let changes = null;
  if (prev && prev.files) {
    const out = { prevAt: prev.checkedAt || 0, newFiles: 0, newByGroup: {}, removed: 0, newSuggestions: 0 };
    for (const id of Object.keys(files)) if (!prev.files[id]) { out.newFiles++; const g = groupOf[id]; if (g) out.newByGroup[g] = (out.newByGroup[g] || 0) + 1; }
    for (const id of Object.keys(prev.files)) if (!files[id]) out.removed++;
    const was = new Set(prev.findingKeys || []);
    for (const k of findingKeys) if (!was.has(k)) out.newSuggestions++;
    changes = out;
  }
  const lastFull = mode === "full" ? t0 : (prev && prev.lastFull) || t0;
  const statusText = JSON.stringify({ v: 1, source: src, by: "scanner", folder: rootName, checkedAt: t0, groups: S.statusOf(st.scopes, t0).groups, lastFull, changes });
  want.push({ scope: "company", name: statusName, text: statusText, h: hashOf(statusText), always: true });

  const toSend = [], withheld = new Set(), pWrote = (prev && prev.wrote) || {};
  for (const w of want) {
    const keyChanged = approved[w.scope] && pKeyVer[w.scope] !== approved[w.scope].version;
    // Someone else wrote on top of our last write (or the state predates this record): write it again.
    const overwritten = w.text !== null && sh.serverVer[w.name] !== pWrote[w.name];
    if (!w.always && !keyChanged && !overwritten && w.h === pHashes[w.name]) continue;
    if (w.text === null && !w.force) continue;
    if (!approved[w.scope]) { withheld.add(w.scope); continue; }
    toSend.push(w);
  }
  for (const s of withheld) log((src === "google" ? "" : WORD[src] + ": ") + "Results for " + s + " held back: " + (notes[s] || "no approved key for this group yet; ask an Admin to refresh the scanner map") + ".");

  // 5. Lock, sign and send in calls of at most 5 MB and 200 items, each at the server's current version + 1.
  async function seal(w) {
    const row = await K.writeItem(approved[w.scope], w.name, { v: w.text, at: t0 }, signer, (sh.serverVer[w.name] || 0) + 1);
    const item = { scope: row.scope, name: row.name, key_version: row.version, version: row.rev, blob: row.blob, sig: row.sig, signer: row.signer };
    const size = Buffer.byteLength(JSON.stringify(row.blob));
    if (size > limits.maxItemBlob) throw serverError("One part of the scan results is too large to send (" + size + " bytes; the limit is " + limits.maxItemBlob + "). Nothing was saved.");
    return item;
  }
  const byName = {}, payload = [];
  for (const w of toSend) { byName[w.name] = w; payload.push(await seal(w)); }
  let sent = 0;
  for (let batch of batches(payload, limits)) {
    let res = await supabase.put(batch);
    if (res && res.ok !== true && res.error === "version_conflict") {
      // Someone (a browser) wrote one of these items since we read the versions: read them again, retry once.
      log("An item changed on the server since this run started: reading the current versions and trying once more.");
      const keys = await supabase.keys();
      sh.serverVer = Object.assign({}, (keys && keys.versions) || {});
      const again = [];
      for (const it of batch) again.push(await seal(byName[it.name]));
      batch = again;
      res = await supabase.put(batch);
    }
    if (!res || res.ok !== true) throw serverError("The CleanByte server refused the scan results (" + ((res && res.error) || "no answer") + ")" + (res && res.hint ? ": " + res.hint : "") + ". Nothing new was saved; the next run tries again.");
    for (const it of batch) sh.serverVer[it.name] = it.version;
    sent += batch.length;
    await lease.touch();
  }

  // 6. Save the state only now: every write of this run was accepted.
  const hashes = Object.assign({}, pHashes), keyVer = Object.assign({}, pKeyVer), tombVer = Object.assign({}, pTomb);
  for (const w of toSend) { hashes[w.name] = w.h; if (w.text === null) tombVer[w.name] = sh.serverVer[w.name]; else delete tombVer[w.name]; }
  // The version this scanner last wrote, per item it wants on the server (held-back groups keep their old record).
  const wrote = {}, sentNames = new Set(toSend.map((w) => w.name));
  for (const w of want) {
    if (w.text === null) continue;
    if (sentNames.has(w.name)) wrote[w.name] = sh.serverVer[w.name];
    else if (pWrote[w.name] !== undefined) wrote[w.name] = pWrote[w.name];
  }
  for (const g of Object.keys(st.scopes)) if (approved[g] && !withheld.has(g)) keyVer[g] = approved[g].version;
  if (approved.company) keyVer.company = approved.company.version;
  await lease.renew();   // still ours: a run whose lease was taken over (by the full job) never saves its state
  await saveState(store, (prev && prev.shards) || {}, {
    meta: { rootName, root: read.root, sameName: read.sameName, nFolders: read.nFolders,
      leaves: Object.fromEntries(Object.keys(st.scopes).map((g) => [g, st.scopes[g].leaves])),
      tokens: read.tokens, lastFull, ms, hashes, keyVer, tombVer, wrote, checkedAt: t0 },
    files, folders: read.folders, scopes: st.scopes
  });
  const bytes = Object.keys(st.scopes).reduce((a, g) => a + ((st.scopes[g].totals && +st.scopes[g].totals.bytes) || 0), 0);
  const summary = { mode, files: fileList.length, sent, withheld: Array.from(withheld).sort() };
  log((src === "google" ? "Done" : WORD[src] + " done") + " (" + mode + "): " + summary.files + " files, " + sent + " locked items sent" + (summary.withheld.length ? ", " + summary.withheld.length + " group(s) held back" : "") + ".");
  return Object.assign(summary, { bytes });
}

module.exports = { run, pathOf, pidsOf, approveKeys, belongs, NOT_APPROVED };
