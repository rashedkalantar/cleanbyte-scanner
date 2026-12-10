// Dropbox, read-only: file properties of one Dropbox account (or one folder of it), through a refresh token that
// the client's Admin stored in their own Google Cloud. Scopes are exactly account_info.read, files.metadata.read and
// sharing.read: nothing can be changed, and what is inside files is never read. Plain fetch, no library.
// The refresh token and access tokens are never put in an error message, a log or a return value: errors carry only
// the HTTP status and Dropbox's error tag (the first part of error_summary).
//
// Entries are shaped like the dashboard's own Dropbox mapping (assets/js/dropbox.js, mapEntry) so a Dropbox scan gives
// the same results in the cloud scanner and in the browser: folders get their lower-case path as id, files keep their
// Dropbox file id, and every entry's parent is the lower-case path of its folder (the root's id for top-level entries).
//
// The object scan.js uses (stateless; the same method names as src/google.js where they exist):
//   users()                  -> [{email, suspended:false, deleted:false}]   the account's own email
//   findRoot(path?)          -> {root: {id, name}, sameName: 1} | null      "" = whole Dropbox; a missing folder = null
//   listTree(rootId?)        -> {folders, files}                            everything under the root
//   startPageToken()         -> cursor                                      taken before listTree
//   changes(who, cursor)     -> {changes: [{fileId, removed, file, removedPath}], newStartPageToken}; a Dropbox
//                               "reset" throws an error with expiredToken = true
//   sharedLinkIds()          -> Set of lower-case paths that have a public link
"use strict";
const { dropboxError } = require("./errors");

const API = "https://api.dropboxapi.com/";
const FOLDER = "application/vnd.google-apps.folder";
const KEY = "qnbnigdw7zmdijx"; // CleanByte's Dropbox app key: public, no secret exists
const PAGE = 2000;
const WHOLE = "dropbox-root"; // id of the whole Dropbox (scan.js stops its parent walk on a falsy id)

// "", "/" and blanks mean the whole Dropbox; otherwise one trailing "/" is removed.
function normRoot(r) { let t = String(r == null ? "" : r).trim(); if (t === "/") t = ""; else if (t.endsWith("/")) t = t.slice(0, -1); return t; }

// The dashboard's extension -> MIME table (assets/js/demo-files.js). No extension counts as "txt", as there.
const MIME = { pdf: "application/pdf", csv: "text/csv", txt: "text/plain", docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document", xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", pptx: "application/vnd.openxmlformats-officedocument.presentationml.presentation", mp4: "video/mp4", zip: "application/zip", jpg: "image/jpeg", tmp: "application/octet-stream", bak: "application/octet-stream" };
function ext(n) { const m = /\.([a-z0-9]+)$/i.exec(n); return m ? m[1].toLowerCase() : "txt"; }
function mime(name) { return MIME[ext(name)] || "application/octet-stream"; }

function parentOf(p) { const i = String(p).lastIndexOf("/"); return i <= 0 ? "" : String(p).slice(0, i); }
function tagOf(s) { const t = String(s || "").split("/")[0]; return /^[A-Za-z0-9_.-]{1,60}$/.test(t) ? t : ""; }

function createDropbox(opts) {
  const refreshToken = opts.refreshToken, appKey = opts.appKey || KEY, root = normRoot(opts.root), rootLower = root.toLowerCase();
  const doFetch = opts.fetch || globalThis.fetch;
  const sleep = opts.sleep || ((ms) => new Promise((ok) => setTimeout(ok, ms)));
  const now = opts.now || Date.now;
  let access = null, accessUntil = 0, account = null;

  // One HTTP call with up to 2 retries on 429 and 5xx (Retry-After in seconds, at most 30).
  async function send(url, init) {
    for (let tries = 0; ; tries++) {
      let res;
      try { res = await doFetch(url, init); } catch (e) { throw dropboxError("Dropbox could not be reached."); }
      if ((res.status === 429 || res.status >= 500) && tries < 2) {
        const ra = Number(res.headers && res.headers.get && res.headers.get("Retry-After"));
        await sleep(Math.min(30, ra > 0 ? ra : 1) * 1000);
        continue;
      }
      return res;
    }
  }
  async function body(res) { try { return await res.json(); } catch (e) { return {}; } }

  async function token() {
    if (access && now() < accessUntil) return access;
    const res = await send(API + "oauth2/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: refreshToken, client_id: appKey }).toString() });
    const data = await body(res);
    if (res.status !== 200 || !data.access_token) {
      const tag = tagOf(data.error);
      throw dropboxError("Dropbox refused the sign-in (" + res.status + (tag ? " " + tag : "") + "). The Admin needs to connect Dropbox again on the scanner setup page.");
    }
    access = data.access_token; accessUntil = now() + Math.max(60, (data.expires_in || 14400) - 60) * 1000;
    return access;
  }

  async function rpc(path, args, again) {
    const res = await send(API + "2/" + path, { method: "POST", headers: { Authorization: "Bearer " + await token(), "Content-Type": "application/json" }, body: JSON.stringify(args === undefined ? null : args) });
    if (res.status === 401 && !again) { access = null; return rpc(path, args, true); }
    if (res.status !== 200) {
      let text = ""; try { text = await res.text(); } catch (e) { text = ""; }
      let sum = ""; try { sum = JSON.parse(text).error_summary; } catch (e) { sum = ""; }
      const tag = tagOf(sum);
      const e = dropboxError("Dropbox said " + res.status + (tag ? " " + tag : "") + ".");
      e.status = res.status; e.tag = tag;
      throw e;
    }
    return body(res);
  }

  async function who() {
    if (!account) {
      const a = await rpc("users/get_current_account", null);
      account = { name: a && a.name && a.name.display_name ? a.name.display_name : "", email: a && a.email ? String(a.email).toLowerCase() : "" };
    }
    return account;
  }

  // Next page guard: a cursor seen before means Dropbox is not moving on. No page limit (no limits, 2026-12-10).
  function stalled(sent, got, seen) {
    if (got && (got === sent || seen.has(got))) throw dropboxError("Dropbox kept sending the same page.");
    if (got) seen.add(got);
  }

  // Despite the name, the set holds lower-case paths (path_lower), as the dashboard keys public links.
  async function sharedLinkIds() {
    const out = new Set();
    try {
      let cursor; const seen = new Set();
      do {
        const sent = cursor;
        const r = await rpc("sharing/list_shared_links", cursor ? { cursor } : {});
        if (r.has_more) stalled(sent, r.cursor, seen);
        for (const l of r.links || []) {
          const vis = l.link_permissions && l.link_permissions.resolved_visibility;
          if (l.path_lower && vis && vis[".tag"] === "public") out.add(l.path_lower);
        }
        cursor = r.has_more ? r.cursor : null;
      } while (cursor);
    } catch (e) { if (e.exitCode === 3 && /same page/.test(e.message)) throw e; /* public links are a bonus; the scan works without them */ }
    return out;
  }

  // One Dropbox entry -> a Drive-shaped one (see the header).
  function shape(e, pub, a) {
    const parts = String(e.path_display || "").split("/"); parts.pop();
    const lower = String(e.path_lower || e.path_display || "").toLowerCase();
    const o = { name: e.name, owners: a.name || a.email ? [{ displayName: a.name, emailAddress: a.email || undefined }] : [],
      webViewLink: "https://www.dropbox.com/home" + encodeURI(parts.join("/")), dp: e.path_display, parents: [parentOf(lower) || (root === "" ? WHOLE : "")] };
    if (e[".tag"] === "folder") return Object.assign(o, { id: lower, mimeType: FOLDER });
    return Object.assign(o, { id: e.id, mimeType: mime(e.name), size: e.size, md5Checksum: e.content_hash,
      rev: e.rev, createdTime: e.client_modified, modifiedTime: e.client_modified, permissions: pub.has(lower) ? [{ type: "anyone", role: "reader" }] : [] });
  }

  return {
    async users() { const a = await who(); return [{ email: a.email, suspended: false, deleted: false }]; },
    async findRoot(path) {
      const p = path == null ? root : normRoot(path);
      if (p === "") return { root: { id: WHOLE, name: "Dropbox" }, sameName: 1 };
      let m;
      try { m = await rpc("files/get_metadata", { path: p }); } catch (e) { if (e.status === 409 && e.tag === "path") return null; throw e; }
      if (!m || m[".tag"] !== "folder") return null;
      return { root: { id: String(m.path_lower || p).toLowerCase(), name: m.name }, sameName: 1 };
    },
    async listTree(rootId) {
      const path = rootId === WHOLE ? "" : rootId == null ? root : rootId, own = path.toLowerCase();
      const a = await who(), pub = await sharedLinkIds(), folders = [], files = [];
      let r = await rpc("files/list_folder", { path, recursive: true, limit: PAGE });
      const seen = new Set();
      for (;;) {
        for (const e of r.entries || []) {
          if (e[".tag"] === "folder") { if (own && String(e.path_lower || "").toLowerCase() === own) continue; folders.push(shape(e, pub, a)); }
          else if (e[".tag"] === "file") files.push(shape(e, pub, a));
        }
        if (!r.has_more) break;
        const sent = r.cursor;
        r = await rpc("files/list_folder/continue", { cursor: sent });
        if (r.has_more) stalled(sent, r.cursor, seen);
      }
      return { folders, files };
    },
    async startPageToken() {
      const r = await rpc("files/list_folder/get_latest_cursor", { path: root, recursive: true });
      return r.cursor;
    },
    async changes(_who, cursor) {
      const raw = [];
      let cur = cursor; const seen = new Set();
      for (;;) {
        let r;
        try { r = await rpc("files/list_folder/continue", { cursor: cur }); }
        catch (e) { if (e.tag === "reset") { const x = new Error("The Dropbox changes cursor expired."); x.expiredToken = true; throw x; } throw e; }
        raw.push(...(r.entries || []).filter((e) => !(rootLower && e[".tag"] === "folder" && String(e.path_lower || "").toLowerCase() === rootLower)));
        const sent = cur; cur = r.cursor;
        if (!r.has_more) break;
        stalled(sent, cur, seen);
      }
      const live = raw.filter((e) => e[".tag"] === "file" || e[".tag"] === "folder");
      const a = live.length ? await who() : null, pub = live.some((e) => e[".tag"] === "file") ? await sharedLinkIds() : new Set();
      const out = [];
      for (const e of raw) {
        if (e[".tag"] === "deleted") out.push({ fileId: null, removed: true, removedPath: String(e.path_lower || "").toLowerCase() });
        else if (e[".tag"] === "file" || e[".tag"] === "folder") { const file = shape(e, pub, a); out.push({ fileId: file.id, removed: false, file }); }
      }
      return { changes: out, newStartPageToken: cur };
    },
    sharedLinkIds
  };
}

module.exports = { createDropbox, mime, FOLDER, KEY };
