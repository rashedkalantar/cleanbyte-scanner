// Google Workspace, read-only: Drive file properties and the user directory, through a service account with
// domain-wide delegation. Scopes are exactly these two (nothing can be changed with them):
//   drive.metadata.readonly          file properties (name, size, dates, owner, sharing), never what is inside files
//   admin.directory.user.readonly    which accounts are active, suspended or deleted
// The directory and shared drives are read as CB_ADMIN_EMAIL; each person's own files are read as that person
// (domain-wide delegation lets the service account act as each user, read-only). googleapis is loaded only here, so
// tests (which use a fake with the same methods) never need it.
// Sign-in: keyless by default (see delegatedToken); with CB_GOOGLE_SA_KEY a service account key is used instead.
//
// The object scan.js uses (`who` = a person's email; the admin's email for shared drives and the root folder):
//   users()                    -> [{email, suspended, deleted}]
//   findRoot(name)             -> {root: {id, name}, sameName} | null   oldest folder with this name in the admin's Drive
//   listTree(rootId)           -> {folders, files}   everything under that folder (admin)
//   listOwned(who)             -> {folders, files}   files and folders this person owns (My Drive)
//   listSharedDrives(ids)      -> {folders, files}   everything in these shared drives (the map's sharedDriveIds), as the admin
//   listAllSharedDrives()      -> {folders, files}   everything in every shared drive the admin account is a member of
//                                 (used when the map lists no shared drives; drives.list would need a wider scope, so
//                                 this lists all files the admin can see and keeps those in a shared drive)
//   startPageToken(who)        -> token for that person's Drive changes list
//   changes(who, token)        -> {changes: [{fileId, removed, file}], newStartPageToken}; an expired token throws an
//                                 error with expiredToken = true
"use strict";

const SCOPES = [
  "https://www.googleapis.com/auth/drive.metadata.readonly",
  "https://www.googleapis.com/auth/admin.directory.user.readonly"
];
const FOLDER = "application/vnd.google-apps.folder";
const FIELDS = "id,name,mimeType,size,md5Checksum,createdTime,modifiedTime,viewedByMeTime,owners(displayName,emailAddress),driveId,shared,permissions(type,role),webViewLink,parents,trashed";
const ALL = { supportsAllDrives: true, includeItemsFromAllDrives: true };

// A Drive query string literal: backslashes and single quotes escaped.
function quote(s) { return "'" + String(s).replace(/\\/g, "\\\\").replace(/'/g, "\\'") + "'"; }

function split(items) {
  const folders = [], files = [];
  for (const it of items) (it.mimeType === FOLDER ? folders : files).push(it);
  return { folders, files };
}

// Keyless domain-wide delegation (preferred): the job's own service account signs the delegation assertion through the
// IAM Credentials API (signJwt; the service account needs roles/iam.serviceAccountTokenCreator on itself), and the
// signed assertion is exchanged for an access token acting as `subject`. No service account key exists anywhere.
const TOKEN_URL = "https://oauth2.googleapis.com/token";
function assertionClaims(o) {
  const iat = Math.floor(o.now / 1000);
  return { iss: o.serviceAccount, sub: o.subject, scope: o.scopes.join(" "), aud: TOKEN_URL, iat, exp: iat + 3600 };
}
// o = {serviceAccount, subject, scopes, now, signJwt(email, payloadText) -> signed JWT, fetch}
async function delegatedToken(o) {
  const claims = assertionClaims(o);
  const signed = await o.signJwt(o.serviceAccount, JSON.stringify(claims));
  const res = await o.fetch(TOKEN_URL, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: signed }).toString() });
  let data = {}; try { data = await res.json(); } catch (e) { data = {}; }
  if (res.status !== 200 || !data.access_token) { const e = new Error("Google refused the delegated sign-in" + (data.error ? " (" + data.error + ")" : "") + "."); e.code = res.status; throw e; }
  return { access_token: data.access_token, expiry_date: o.now + (data.expires_in || 3600) * 1000 };
}

function createGoogle(opts) {
  const { google } = require("googleapis");
  const cred = opts.credentials, admin = opts.subject;
  let signer = null, saEmail = opts.serviceAccount || "";
  async function keyless() {
    if (!signer) {
      const auth = new google.auth.GoogleAuth({ scopes: ["https://www.googleapis.com/auth/cloud-platform"] });
      const client = await auth.getClient();
      if (!saEmail) saEmail = (await auth.getCredentials()).client_email;
      signer = async (email, payload) => {
        const r = await client.request({ url: "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/" + encodeURIComponent(email) + ":signJwt", method: "POST", data: { payload } });
        return r.data.signedJwt;
      };
    }
    return signer;
  }
  function authFor(subject) {
    if (cred) return new google.auth.JWT({ email: cred.client_email, key: cred.private_key, scopes: SCOPES, subject });
    const c = new google.auth.OAuth2();
    c.refreshHandler = async () => delegatedToken({ serviceAccount: saEmail, subject, scopes: SCOPES, now: Date.now(), signJwt: await keyless(), fetch: globalThis.fetch });
    return c;
  }
  const clients = new Map();
  function drive(who) {
    const subject = who || admin;
    if (!clients.has(subject)) clients.set(subject, google.drive({ version: "v3", auth: authFor(subject) }));
    return clients.get(subject);
  }
  const directory = google.admin({ version: "directory_v1", auth: authFor(admin) });

  async function listPages(who, params) {
    const out = [];
    let pageToken;
    do {
      const r = await drive(who).files.list(Object.assign({}, ALL, params, { pageSize: 1000, pageToken }));
      out.push(...(r.data.files || []));
      pageToken = r.data.nextPageToken;
    } while (pageToken);
    return out;
  }

  return {
    async users() {
      const out = [];
      for (const showDeleted of [false, true]) {
        let pageToken;
        do {
          const r = await directory.users.list({ customer: "my_customer", maxResults: 500, pageToken, showDeleted: showDeleted ? "true" : undefined,
            fields: "nextPageToken,users(primaryEmail,suspended)" });
          for (const u of r.data.users || []) out.push({ email: String(u.primaryEmail || "").toLowerCase(), suspended: !!u.suspended, deleted: showDeleted });
          pageToken = r.data.nextPageToken;
        } while (pageToken);
      }
      return out;
    },
    async findRoot(name) {
      const found = await listPages(admin, { q: "name = " + quote(name) + " and mimeType = '" + FOLDER + "' and trashed = false", fields: "nextPageToken,files(id,name,createdTime)", orderBy: "createdTime", corpora: "user" });
      if (!found.length) return null;
      return { root: { id: found[0].id, name: found[0].name }, sameName: found.length };
    },
    async listTree(rootId) {
      const folders = [], files = [];
      let level = [rootId];
      while (level.length) {
        const next = [];
        for (let i = 0; i < level.length; i += 40) {
          const ids = level.slice(i, i + 40);
          const items = await listPages(admin, { q: "(" + ids.map((id) => quote(id) + " in parents").join(" or ") + ") and trashed = false", fields: "nextPageToken,files(" + FIELDS + ")", corpora: "allDrives" });
          for (const it of items) { if (it.mimeType === FOLDER) { folders.push(it); next.push(it.id); } else files.push(it); }
        }
        level = next;
      }
      return { folders, files };
    },
    async listOwned(who) {
      return split(await listPages(who, { q: "'me' in owners and trashed = false", fields: "nextPageToken,files(" + FIELDS + ")", corpora: "user" }));
    },
    async listSharedDrives(ids) {
      const all = [];
      for (const id of ids || []) all.push(...await listPages(admin, { q: "trashed = false", fields: "nextPageToken,files(" + FIELDS + ")", corpora: "drive", driveId: id }));
      return split(all.filter((f) => f.driveId));
    },
    async listAllSharedDrives() {
      return split((await listPages(admin, { q: "trashed = false", fields: "nextPageToken,files(" + FIELDS + ")", corpora: "allDrives" })).filter((f) => f.driveId));
    },
    async startPageToken(who) {
      const r = await drive(who).changes.getStartPageToken({ supportsAllDrives: true });
      return r.data.startPageToken;
    },
    async changes(who, token) {
      const out = [];
      let pageToken = token;
      for (;;) {
        let r;
        try {
          r = await drive(who).changes.list(Object.assign({}, ALL, { pageToken, pageSize: 1000, includeRemoved: true,
            fields: "nextPageToken,newStartPageToken,changes(fileId,removed,changeType,file(" + FIELDS + "))" }));
        } catch (e) {
          const code = e.code || (e.response && e.response.status);
          if (code === 404 || code === 410 || (code === 400 && /page ?token/i.test(e.message || ""))) { const x = new Error("The Drive changes token expired."); x.expiredToken = true; throw x; }
          throw e;
        }
        for (const c of r.data.changes || []) if (c.changeType !== "drive") out.push({ fileId: c.fileId, removed: !!c.removed, file: c.file || null });
        if (r.data.newStartPageToken) return { changes: out, newStartPageToken: r.data.newStartPageToken };
        pageToken = r.data.nextPageToken;
      }
    }
  };
}

module.exports = { createGoogle, quote, assertionClaims, delegatedToken, TOKEN_URL, SCOPES, FOLDER, FIELDS };
