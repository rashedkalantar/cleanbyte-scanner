"use strict";
const test = require("node:test");
const assert = require("node:assert");
const C = require("../shared/cbcrypto.js");
const M = require("../shared/scannermap.js");
const F = require("../testkit/fakes.js");

test("scanner map: made by an Admin, opened by the scanner", async () => {
  const w = await F.world();
  const env = await F.envelope(w, { counter: 4 });
  assert.deepStrictEqual(Object.keys(env).sort(), ["ct", "epk", "iv", "v"]);
  assert.ok(!JSON.stringify(env).includes("alice"));
  const doc = await M.openOwnerMap(env, w.seal.privateKey, { companyId: F.CO, adminFingerprint: w.adminFpr.toLowerCase(), minCounter: 4 });
  assert.strictEqual(doc.owners["alice@co.example"], "finance");
  await assert.rejects(M.openOwnerMap(env, w.seal.privateKey, { companyId: F.CO, adminFingerprint: w.adminFpr, minCounter: 5 }), /older/);
  await assert.rejects(M.openOwnerMap(env, w.seal.privateKey, { companyId: "co-2", adminFingerprint: w.adminFpr }), /opened|another company/);
  const other = await C.newKeyPair();
  await assert.rejects(M.openOwnerMap(env, other.privateKey, { companyId: F.CO, adminFingerprint: w.adminFpr }), /opened/);
});

test("scanner map: a changed doc fails the signature check", async () => {
  const w = await F.world();
  const doc = await F.mapDoc(w);
  // Sign one doc, seal another (as a server holding the scanner's public seal key could try).
  const sig = await C.sign(w.admin.privateKey, new TextEncoder().encode(M.TAG + "|" + M.canon(doc)));
  const bad = Object.assign({}, doc, { owners: { "alice@co.example": "hr" } });
  const box = await C.seal(w.seal.publicJwk, new TextEncoder().encode(JSON.stringify({ doc: bad, sig: C.b64(sig), signJwk: w.admin.publicJwk })), new TextEncoder().encode(M.TAG + "|" + F.CO));
  const env = { v: 1, epk: C.b64(box.epk), iv: C.b64(box.iv), ct: C.b64(box.ct) };
  await assert.rejects(M.openOwnerMap(env, w.seal.privateKey, { companyId: F.CO, adminFingerprint: w.adminFpr }), /signature/);
});

test("scanner map: bad department ids and missing company key refused", async () => {
  const w = await F.world();
  const doc = await F.mapDoc(w);
  assert.throws(() => M.check(Object.assign({}, doc, { owners: { "a@b.c": "Finance Team" } })), /department id/);
  const k = Object.assign({}, doc.keys); delete k.company;
  assert.throws(() => M.check(Object.assign({}, doc, { keys: k })), /company key/);
});
