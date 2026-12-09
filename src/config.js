// Setup values, from environment variables. A value may also point to Google Secret Manager: "sm://projects/<p>/secrets/<s>/versions/latest"
// (or mount the secret as an environment variable in Cloud Run). Secret values are never logged or printed.
"use strict";
const C = require("../shared/cbcrypto.js");
const { configError } = require("./errors");

const REQUIRED = ["CB_COMPANY_ID", "CB_SCANNER_TOKEN", "CB_SCANNER_SIGNING_KEY", "CB_SCANNER_SEAL_KEY", "CB_SUPABASE_URL",
  "CB_PUBLISHABLE_KEY", "CB_ADMIN_EMAIL", "CB_ADMIN_SIGN_FPR"];
// The two private keys may instead come as one "scanner keys" bundle (CB_SCANNER_KEYS), the JSON the CleanByte dashboard
// shows once when an Admin creates the scanner: {"v":1,"kind":"cleanbyte-scanner-keys","signingKey":"<b64>","sealKey":"<b64>"}.
const KEYS = ["CB_SCANNER_SIGNING_KEY", "CB_SCANNER_SEAL_KEY"];
// Optional: CB_GOOGLE_SA_KEY (a service account key; only when keyless delegation is not possible),
// CB_SERVICE_ACCOUNT (the job's service account email; found automatically on Cloud Run), CB_ROOT_FOLDER.

async function resolve(value, secrets) {
  if (typeof value !== "string" || value.indexOf("sm://") !== 0) return value;
  if (!secrets) { const { SecretManagerServiceClient } = require("@google-cloud/secret-manager"); secrets = new SecretManagerServiceClient(); }
  const [v] = await secrets.accessSecretVersion({ name: value.slice(5) });
  return v.payload.data.toString("utf8").trim();
}

// CB_SOURCES: "google" (default), "dropbox" or "google,dropbox". Always returned in the fixed order google, dropbox, no duplicates.
const SOURCES = ["google", "dropbox"];
function parseSources(raw) {
  if (raw === undefined || raw === "") return ["google"];
  const asked = String(raw).split(",").map((x) => x.trim().toLowerCase()).filter(Boolean);
  if (!asked.length || asked.some((x) => SOURCES.indexOf(x) < 0))
    throw configError("CB_SOURCES must be google, dropbox or google,dropbox.");
  return SOURCES.filter((x) => asked.indexOf(x) >= 0);
}

async function loadConfig(env, opts) {
  opts = opts || {};
  const bundled = !!env.CB_SCANNER_KEYS;
  const need = bundled ? REQUIRED.filter((k) => KEYS.indexOf(k) < 0) : REQUIRED;
  const missing = need.filter((k) => !env[k]);
  if (!env.CB_STATE_BUCKET && !env.CB_STATE_DIR) missing.push("CB_STATE_BUCKET");
  if (missing.length) throw configError("Missing setup values: " + missing.join(", ") + ".");
  const sources = parseSources(env.CB_SOURCES);
  const dropbox = sources.indexOf("dropbox") >= 0;
  if (dropbox && !env.CB_DROPBOX_TOKEN) throw configError("Missing setup values: CB_DROPBOX_TOKEN (needed because CB_SOURCES includes dropbox).");
  const dropboxRoot = env.CB_DROPBOX_ROOT || "";
  if (dropbox && dropboxRoot && dropboxRoot[0] !== "/") throw configError("CB_DROPBOX_ROOT must be empty (the whole Dropbox) or start with / (for example /CleanByte test folder).");
  const v = {};
  for (const k of need) {
    try { v[k] = await resolve(env[k], opts.secrets); }
    catch (e) { throw configError("Could not read " + k + " from Secret Manager."); }
  }
  if (bundled) {
    let raw, b;
    try { raw = await resolve(env.CB_SCANNER_KEYS, opts.secrets); } catch (e) { throw configError("Could not read CB_SCANNER_KEYS from Secret Manager."); }
    try { b = JSON.parse(String(raw).trim()); } catch (e) { b = null; }
    if (!b || b.v !== 1 || b.kind !== "cleanbyte-scanner-keys" || typeof b.signingKey !== "string" || typeof b.sealKey !== "string")
      throw configError("CB_SCANNER_KEYS is not the scanner keys bundle from CleanByte (copy it again from the setup page).");
    v.CB_SCANNER_SIGNING_KEY = b.signingKey; v.CB_SCANNER_SEAL_KEY = b.sealKey;
  }
  if (!/^[A-Za-z0-9_-]{43}$/.test(v.CB_SCANNER_TOKEN)) throw configError("CB_SCANNER_TOKEN is not in the expected form (43 characters).");
  if (!/^https:\/\/|^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?/.test(v.CB_SUPABASE_URL)) throw configError("CB_SUPABASE_URL must start with https://.");
  if (v.CB_ADMIN_EMAIL.indexOf("@") < 0) throw configError("CB_ADMIN_EMAIL must be an email address.");
  if (!/^[A-Z2-7]{16}$/.test(String(v.CB_ADMIN_SIGN_FPR).replace(/\s+/g, "").toUpperCase())) throw configError("CB_ADMIN_SIGN_FPR must be the Admin's 16-character key fingerprint (for example ABCD EFGH IJKL MNOP).");
  if (env.CB_GOOGLE_SA_KEY) {
    try { v.CB_GOOGLE_SA_KEY = await resolve(env.CB_GOOGLE_SA_KEY, opts.secrets); }
    catch (e) { throw configError("Could not read CB_GOOGLE_SA_KEY from Secret Manager."); }
  }
  let dropboxToken = "";
  if (dropbox) {
    try { dropboxToken = String(await resolve(env.CB_DROPBOX_TOKEN, opts.secrets)).trim(); }
    catch (e) { throw configError("Could not read CB_DROPBOX_TOKEN from Secret Manager."); }
    if (!dropboxToken) throw configError("CB_DROPBOX_TOKEN is empty.");
  }
  // CASA 7b (2026-12-07): the scanner never exports its private keys. Each is read once as extractable only to take
  // its public half (fingerprint, sealed box v2), then imported again as non-extractable; only those copies are kept.
  let signKey, sealKey, signPub, sealPublicJwk, sa = null;
  const pubOf = async (k) => { const j = await globalThis.crypto.subtle.exportKey("jwk", k); return { kty: j.kty, crv: j.crv, x: j.x, y: j.y }; };
  try {
    const raw = C.unb64(v.CB_SCANNER_SIGNING_KEY);
    signPub = await pubOf(await C.importSigningPrivate(raw));
    signKey = await C.importSigningPrivate(raw, false);
  } catch (e) { throw configError("CB_SCANNER_SIGNING_KEY is not a valid signing key."); }
  try {
    const raw = C.unb64(v.CB_SCANNER_SEAL_KEY);
    sealPublicJwk = await pubOf(await C.importPrivate(raw));
    sealKey = await C.importPrivate(raw, false);
  } catch (e) { throw configError("CB_SCANNER_SEAL_KEY is not a valid seal key."); }
  if (v.CB_GOOGLE_SA_KEY) try {
    const raw = v.CB_GOOGLE_SA_KEY.trim();
    sa = JSON.parse(raw[0] === "{" ? raw : Buffer.from(raw, "base64").toString("utf8"));
    if (!sa.client_email || !sa.private_key) throw new Error();
  } catch (e) { throw configError("CB_GOOGLE_SA_KEY is not a Google service account key (JSON)."); }
  // Shown in the first log line: the Admin compares it with CleanByte (People and roles) before approving this scanner.
  let signFpr = "";
  try { signFpr = await C.fingerprint(signPub); }
  catch (e) { throw configError("CB_SCANNER_SIGNING_KEY is not a valid signing key."); }
  return {
    signFpr, companyId: v.CB_COMPANY_ID, token: v.CB_SCANNER_TOKEN, signKey, sealKey, sealPublicJwk, supabaseUrl: v.CB_SUPABASE_URL,
    publishableKey: v.CB_PUBLISHABLE_KEY, adminEmail: v.CB_ADMIN_EMAIL, adminFpr: v.CB_ADMIN_SIGN_FPR, saKey: sa,
    stateBucket: env.CB_STATE_BUCKET || "", stateDir: env.CB_STATE_DIR || "", rootFolder: env.CB_ROOT_FOLDER || "",
    serviceAccount: env.CB_SERVICE_ACCOUNT || "", sources, dropboxToken,
    dropboxAppKey: env.CB_DROPBOX_APP_KEY || "qnbnigdw7zmdijx", dropboxRoot: dropbox ? dropboxRoot : ""
  };
}

module.exports = { loadConfig, REQUIRED };
