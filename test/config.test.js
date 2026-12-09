"use strict";
const test = require("node:test");
const assert = require("node:assert");
const C = require("../shared/cbcrypto.js");
const { loadConfig } = require("../src/config.js");
const { main } = require("../src/main.js");

async function env() {
  const sign = await C.newSigningPair(), seal = await C.newKeyPair(), admin = await C.newSigningPair();
  return {
    CB_COMPANY_ID: "co-1", CB_SCANNER_TOKEN: "A".repeat(43), CB_SCANNER_SIGNING_KEY: C.b64(await C.exportPrivate(sign.privateKey)),
    CB_SCANNER_SEAL_KEY: "sm://projects/p/secrets/seal/versions/latest", CB_SUPABASE_URL: "https://db.example", CB_PUBLISHABLE_KEY: "pk",
    CB_ADMIN_EMAIL: "admin@co.example", CB_ADMIN_SIGN_FPR: await C.fingerprint(admin.publicJwk), CB_STATE_BUCKET: "bucket",
    CB_GOOGLE_SA_KEY: JSON.stringify({ client_email: "scanner@p.iam.gserviceaccount.com", private_key: "-----BEGIN PRIVATE KEY-----" }),
    _seal: C.b64(await C.exportPrivate(seal.privateKey))
  };
}

test("config: values and Secret Manager references are read", async () => {
  const e = await env(), asked = [];
  const secrets = { accessSecretVersion: async ({ name }) => { asked.push(name); return [{ payload: { data: Buffer.from(e._seal + "\n") } }]; } };
  const c = await loadConfig(e, { secrets });
  assert.deepStrictEqual(asked, ["projects/p/secrets/seal/versions/latest"]);
  assert.strictEqual(c.companyId, "co-1");
  assert.strictEqual(c.stateBucket, "bucket");
  assert.ok(c.signKey && c.sealKey);
});

test("config: problems give exit code 2 and never print the secret", async () => {
  const e = await env();
  const bad = Object.assign({}, e, { CB_SCANNER_SIGNING_KEY: "not-a-key-SECRETVALUE", CB_SCANNER_SEAL_KEY: e._seal });
  await assert.rejects(loadConfig(bad), (x) => x.exitCode === 2 && !x.message.includes("SECRETVALUE"));
  await assert.rejects(loadConfig(Object.assign({}, e, { CB_SCANNER_TOKEN: "short", CB_SCANNER_SEAL_KEY: e._seal })), (x) => x.exitCode === 2);
  await assert.rejects(loadConfig({}), (x) => x.exitCode === 2 && /CB_COMPANY_ID/.test(x.message));
  const errs = [], orig = console.error; console.error = (m) => errs.push(m);
  try { assert.strictEqual(await main(["node", "main.js", "check"], {}), 2); assert.strictEqual(await main(["node", "main.js", "sideways"], {}), 2); }
  finally { console.error = orig; }
});

test("config: the keys bundle from the dashboard replaces the two key values; the signing fingerprint is worked out", async () => {
  const sign = await C.newSigningPair(), seal = await C.newKeyPair(), e = await env();
  delete e.CB_SCANNER_SIGNING_KEY; delete e.CB_SCANNER_SEAL_KEY;
  e.CB_SCANNER_KEYS = JSON.stringify({ v: 1, kind: "cleanbyte-scanner-keys", signingKey: C.b64(await C.exportPrivate(sign.privateKey)), sealKey: C.b64(await C.exportPrivate(seal.privateKey)) });
  const c = await loadConfig(e);
  assert.ok(c.signKey && c.sealKey);
  assert.strictEqual(c.signFpr, await C.fingerprint(sign.publicJwk));
  const bad = Object.assign({}, e, { CB_SCANNER_KEYS: '{"v":1,"signingKey":"SECRETVALUE"}' });
  await assert.rejects(loadConfig(bad), (x) => x.exitCode === 2 && /CB_SCANNER_KEYS/.test(x.message) && !x.message.includes("SECRETVALUE"));
  await assert.rejects(loadConfig(Object.assign({}, e, { CB_SCANNER_KEYS: "not json SECRETVALUE" })), (x) => x.exitCode === 2 && !x.message.includes("SECRETVALUE"));
});

test("config: CASA 7b: the scanner's private keys are kept non-extractable; a v2 sealed box opens with the seal public key", async () => {
  const sign = await C.newSigningPair(), seal = await C.newKeyPair(), e = await env();
  e.CB_SCANNER_SIGNING_KEY = C.b64(await C.exportPrivate(sign.privateKey)); e.CB_SCANNER_SEAL_KEY = C.b64(await C.exportPrivate(seal.privateKey));
  const c = await loadConfig(e);
  assert.strictEqual(c.signKey.extractable, false);
  assert.strictEqual(c.sealKey.extractable, false);
  assert.strictEqual(c.signFpr, await C.fingerprint(sign.publicJwk));
  assert.deepStrictEqual(c.sealPublicJwk, seal.publicJwk);
  const box = await C.seal(seal.publicJwk, new TextEncoder().encode("map"), new TextEncoder().encode("aad"));
  const out = await C.openSealed(c.sealKey, box, new TextEncoder().encode("aad"), { publicJwk: c.sealPublicJwk });
  assert.strictEqual(new TextDecoder().decode(out), "map");
  const sig = await C.sign(c.signKey, new TextEncoder().encode("x"));
  assert.ok(await C.verify(sign.publicJwk, new TextEncoder().encode("x"), sig));
});

async function envPlain() { const e = await env(); e.CB_SCANNER_SEAL_KEY = e._seal; return e; }

test("config: sources default to google; dropbox values have defaults", async () => {
  const c = await loadConfig(await envPlain());
  assert.deepStrictEqual(c.sources, ["google"]);
  assert.strictEqual(c.dropboxToken, "");
  assert.strictEqual(c.dropboxAppKey, "qnbnigdw7zmdijx");
  assert.strictEqual(c.dropboxRoot, "");
});

test("config: CB_SOURCES has a fixed order, no duplicates, and refuses unknown values", async () => {
  const e = await envPlain(); e.CB_DROPBOX_TOKEN = "tok";
  const both = await loadConfig(Object.assign({}, e, { CB_SOURCES: "dropbox,google" }));
  assert.deepStrictEqual(both.sources, ["google", "dropbox"]);
  const dup = await loadConfig(Object.assign({}, e, { CB_SOURCES: " Dropbox , dropbox,google,google " }));
  assert.deepStrictEqual(dup.sources, ["google", "dropbox"]);
  const only = await loadConfig(Object.assign({}, e, { CB_SOURCES: "dropbox" }));
  assert.deepStrictEqual(only.sources, ["dropbox"]);
  await assert.rejects(loadConfig(Object.assign({}, e, { CB_SOURCES: "onedrive" })),
    (x) => x.exitCode === 2 && /google/.test(x.message) && /dropbox/.test(x.message) && /CB_SOURCES/.test(x.message));
  await assert.rejects(loadConfig(Object.assign({}, e, { CB_SOURCES: "google,onedrive" })), (x) => x.exitCode === 2);
  await assert.rejects(loadConfig(Object.assign({}, e, { CB_SOURCES: " , " })), (x) => x.exitCode === 2);
});

test("config: dropbox needs CB_DROPBOX_TOKEN, read through the secret resolver; the value is never in messages", async () => {
  const e = await envPlain(); e.CB_SOURCES = "google,dropbox";
  await assert.rejects(loadConfig(e), (x) => x.exitCode === 2 && /CB_DROPBOX_TOKEN/.test(x.message));
  const asked = [];
  const secrets = { accessSecretVersion: async ({ name }) => { asked.push(name); return [{ payload: { data: Buffer.from("refresh-SECRETVALUE\n") } }]; } };
  const c = await loadConfig(Object.assign({}, e, { CB_DROPBOX_TOKEN: "sm://projects/p/secrets/dbx/versions/latest" }), { secrets });
  assert.deepStrictEqual(asked, ["projects/p/secrets/dbx/versions/latest"]);
  assert.strictEqual(c.dropboxToken, "refresh-SECRETVALUE");
  const bad = { accessSecretVersion: async () => { throw new Error("denied SECRETVALUE"); } };
  await assert.rejects(loadConfig(Object.assign({}, e, { CB_DROPBOX_TOKEN: "sm://projects/p/secrets/dbx/versions/latest" }), { secrets: bad }),
    (x) => x.exitCode === 2 && /CB_DROPBOX_TOKEN/.test(x.message) && !x.message.includes("SECRETVALUE"));
  const plain = await loadConfig(Object.assign({}, e, { CB_DROPBOX_TOKEN: "plain-token" }));
  assert.strictEqual(plain.dropboxToken, "plain-token");
});

test("config: a google-only scanner ignores any dropbox token", async () => {
  const e = await envPlain(); e.CB_DROPBOX_TOKEN = "tok";
  const c = await loadConfig(e);
  assert.deepStrictEqual(c.sources, ["google"]);
  assert.strictEqual(c.dropboxToken, "");
});

test("config: CB_DROPBOX_ROOT is empty or starts with /; app key can be overridden", async () => {
  const e = await envPlain(); e.CB_SOURCES = "dropbox"; e.CB_DROPBOX_TOKEN = "tok";
  const ok = await loadConfig(Object.assign({}, e, { CB_DROPBOX_ROOT: "/CleanByte test folder", CB_DROPBOX_APP_KEY: "otherkey" }));
  assert.strictEqual(ok.dropboxRoot, "/CleanByte test folder");
  assert.strictEqual(ok.dropboxAppKey, "otherkey");
  await assert.rejects(loadConfig(Object.assign({}, e, { CB_DROPBOX_ROOT: "CleanByte test folder" })), (x) => x.exitCode === 2 && /CB_DROPBOX_ROOT/.test(x.message));
});

test("config: a dropbox-only scanner does not need the Google values but still needs the Admin values", async () => {
  const e = await envPlain(); e.CB_SOURCES = "dropbox"; e.CB_DROPBOX_TOKEN = "tok";
  delete e.CB_GOOGLE_SA_KEY; delete e.CB_ROOT_FOLDER;
  const c = await loadConfig(e);
  assert.deepStrictEqual(c.sources, ["dropbox"]);
  assert.strictEqual(c.saKey, null);
  for (const k of ["CB_ADMIN_EMAIL", "CB_ADMIN_SIGN_FPR"]) {
    const m = Object.assign({}, e); delete m[k];
    await assert.rejects(loadConfig(m), (x) => x.exitCode === 2 && x.message.includes(k));
  }
});
