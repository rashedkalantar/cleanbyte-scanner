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
