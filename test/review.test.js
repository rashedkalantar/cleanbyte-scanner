"use strict";
// Review round 1 (Task 5): orphan chunks, one run at a time, people without Drive, sharded state, keyless delegation,
// reserved groups, shared drives limited to the map.
const test = require("node:test");
const assert = require("node:assert");
const F = require("../testkit/fakes.js");
const M = require("../shared/scannermap.js");
const { run } = require("../src/scan.js");
const { createSupabase } = require("../src/supabase.js");
const { memoryStore } = require("../src/state.js");
const { loadState } = require("../src/statefiles.js");
const lease = require("../src/lease.js");
const G = require("../src/google.js");

const NOW = Date.parse("2026-12-05T08:00:00.000Z");
async function setup(o) {
  o = o || {};
  const w = await F.world(), srv = F.server(w), g = F.google(), store = memoryStore(), logs = [];
  srv.map = await F.envelope(w, o.map);
  const supabase = createSupabase({ url: "https://db.example", publishableKey: "pk", token: "x".repeat(43), fetch: srv.fetch, sleep: async () => {}, baseWait: 1 });
  const deps = { config: F.config(w), google: g, supabase, store, log: (m) => logs.push(m), now: () => NOW, sleep: async () => {} };
  return { w, srv, g, store, logs, deps, go: (mode, extra) => run(Object.assign({}, deps, extra || {}), { mode }) };
}
const allPut = (srv) => srv.puts.flat();

test("I1: a stray chunk on the server (lost state or a browser write) is tombstoned once", async () => {
  const t = await setup();
  t.srv.rows["dept:hr|scan-google/dept:hr/b:1"] = { scope: "dept:hr", name: "scan-google/dept:hr/b:1", version: 3 };
  t.srv.rows["dept:other|scan-google/dept:other/b:"] = { scope: "dept:other", name: "scan-google/dept:other/b:", version: 1 };  // no approved key: left alone
  await t.go("full");
  const tomb = allPut(t.srv).find((i) => i.name === "scan-google/dept:hr/b:1");
  assert.ok(tomb, "stray chunk not tombstoned");
  assert.strictEqual(tomb.version, 4);
  assert.strictEqual((await F.openRow(t.w, tomb)).v, null);
  assert.ok(!allPut(t.srv).some((i) => i.scope === "dept:other"));
  t.srv.puts.length = 0;
  await t.go("check");
  assert.ok(!allPut(t.srv).some((i) => i.name === "scan-google/dept:hr/b:1"), "tombstone written again");
});

test("I2: a live lease makes a check do nothing; a full pass waits, then gives up; an expired lease is taken over", async () => {
  const t = await setup();
  await t.store.put("lease.json", { holder: "other", mode: "full", started: NOW, expires: NOW + 20 * 60000 });
  const r = await t.go("check");
  assert.strictEqual(r.mode, "skipped");
  assert.strictEqual(t.srv.puts.length, 0);
  assert.strictEqual(t.store.peek("state/meta.json"), null);
  assert.ok(t.logs.some((l) => /Another scanner run is still working/.test(l)));
  const waits = [];
  const r2 = await t.go("full", { sleep: async (ms) => { waits.push(ms); } });
  assert.strictEqual(r2.mode, "skipped");
  assert.ok(waits.length >= 2);
  // Expired: taken over, run completes, lease released afterwards.
  await t.store.put("lease.json", { holder: "other", mode: "full", started: 1, expires: NOW - 1000 });
  const r3 = await t.go("full");
  assert.strictEqual(r3.mode, "full");
  assert.ok(t.store.peek("state/meta.json"));
  assert.strictEqual(t.store.peek("lease.json").expires, 0);
});

test("I2: lease create-if-absent, renewal, and losing it to a takeover", async () => {
  const store = memoryStore();
  let clock = 1000;
  const a = await lease.acquire(store, { mode: "full", ttl: 60000, now: () => clock, holder: "a" });
  assert.ok(a);
  assert.strictEqual(await lease.acquire(store, { mode: "check", ttl: 60000, now: () => clock, holder: "b" }), null);
  clock += 30000; await a.touch();                       // renewed (more than a third of the time passed)
  assert.strictEqual(store.peek("lease.json").expires, clock + 60000);
  clock += 61000;                                        // a stopped renewing: b takes over
  const b = await lease.acquire(store, { mode: "check", ttl: 60000, now: () => clock, holder: "b" });
  assert.ok(b);
  await assert.rejects(a.renew(), lease.LeaseLost);
});

test("I3: a person whose Drive Google refuses is skipped (count logged, no names); admin and shared-drive failures stop the run", async () => {
  const t = await setup();
  t.deps.config.rootFolder = "";
  t.g.fail["listOwned:carol@co.example"] = { code: 403, message: "Drive is not enabled for this user" };
  const r = await t.go("full");
  assert.strictEqual(r.files, 4);
  assert.ok(t.logs.some((l) => /1 person/.test(l) && !/carol/.test(l)));
  // Later: carol's changes stream fails too; she keeps her (empty) state and the run succeeds.
  delete t.g.fail["listOwned:carol@co.example"];
  t.g.fail["start:carol@co.example"] = { code: 400, message: "failedPrecondition" };
  const r2 = await t.go("check");
  assert.strictEqual(r2.mode, "check");
  const t2 = await setup();
  t2.deps.config.rootFolder = "";
  t2.g.fail["listOwned:admin@co.example"] = { code: 403 };
  await assert.rejects(t2.go("full"), (e) => e.exitCode === 3);
  const t3 = await setup();
  t3.deps.config.rootFolder = "";
  t3.g.fail["listSharedDrives"] = { code: 500 };
  await assert.rejects(t3.go("full"), (e) => e.exitCode === 3);
});

test("I3: a person skipped on a later full pass keeps their files as last seen", async () => {
  const t = await setup();
  t.deps.config.rootFolder = "";
  await t.go("full");
  t.g.fail["listOwned:carol@co.example"] = { code: 403 };
  const r = await t.go("full");
  assert.strictEqual(r.files, 5);
  assert.ok((await loadState(t.store)).files.a4);
});

test("I4: state is sharded per chunk; a check writes only the touched shards and the meta", async () => {
  const t = await setup();
  await t.go("full");
  const names = t.store.names();
  assert.ok(!names.includes("state.json"));
  assert.ok(names.includes("state/meta.json"));
  assert.ok(names.some((n) => /^state\/files\/finance\/b\.json$/.test(n)), names.join(" "));
  assert.ok(names.some((n) => /^state\/folders\/\d\d\.json$/.test(n)));
  const st = await loadState(t.store);
  assert.strictEqual(Object.keys(st.files).length, 6);
  t.store.writes.length = 0;
  t.g.pending["admin@co.example"] = [{ fileId: "a7", removed: false, file: F.f("a7", "Budget.xlsx", "alice@co.example") }];
  await t.go("check");
  const stateWrites = t.store.writes.filter((n) => n.indexOf("state/") === 0).sort();
  assert.deepStrictEqual(stateWrites, ["state/files/finance/b.json", "state/meta.json"]);
  assert.ok((await loadState(t.store)).files.a7);
});

test("I4: a group that empties removes its shard", async () => {
  const t = await setup();
  await t.go("full");
  t.g.pending["admin@co.example"] = [{ fileId: "a4", removed: true, file: null }];
  await t.go("check");
  assert.ok(!t.store.names().some((n) => n.indexOf("state/files/unassigned/") === 0));
});

test("I5: keyless delegation assertion and token exchange", async () => {
  const claims = G.assertionClaims({ serviceAccount: "scanner@p.iam.gserviceaccount.com", subject: "alice@co.example", scopes: G.SCOPES, now: NOW });
  assert.deepStrictEqual(claims, { iss: "scanner@p.iam.gserviceaccount.com", sub: "alice@co.example", scope: G.SCOPES.join(" "),
    aud: "https://oauth2.googleapis.com/token", iat: NOW / 1000, exp: NOW / 1000 + 3600 });
  const signed = [], posts = [];
  const tok = await G.delegatedToken({ serviceAccount: "scanner@p.iam.gserviceaccount.com", subject: "alice@co.example", scopes: G.SCOPES, now: NOW,
    signJwt: async (email, payload) => { signed.push([email, JSON.parse(payload)]); return "signed.jwt.value"; },
    fetch: async (url, init) => { posts.push([url, init.body]); return { status: 200, json: async () => ({ access_token: "at", expires_in: 3599 }) }; } });
  assert.deepStrictEqual(tok, { access_token: "at", expiry_date: NOW + 3599000 });
  assert.strictEqual(signed[0][0], "scanner@p.iam.gserviceaccount.com");
  assert.strictEqual(signed[0][1].sub, "alice@co.example");
  assert.strictEqual(posts[0][0], "https://oauth2.googleapis.com/token");
  assert.ok(posts[0][1].includes("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer") && posts[0][1].includes("assertion=signed.jwt.value"));
  await assert.rejects(G.delegatedToken({ serviceAccount: "s", subject: "x", scopes: G.SCOPES, now: NOW, signJwt: async () => "j",
    fetch: async () => ({ status: 401, json: async () => ({ error: "unauthorized_client" }) }) }), /unauthorized_client/);
});

test("reserved groups cannot be a person's department", async () => {
  const w = await F.world();
  const doc = await F.mapDoc(w);
  for (const d of ["former", "shared", "unassigned"]) assert.throws(() => M.check(Object.assign({}, doc, { owners: { "a@co.example": d } })), /reserved/);
});

test("shared drives: only the drives listed in the map are read", async () => {
  const t = await setup();
  t.deps.config.rootFolder = "";
  t.g.files.push(F.f("x1", "Other drive file.pdf", "erin@co.example", { driveId: "sd9" }));
  const r = await t.go("full");
  assert.ok(t.g.calls.includes("listSharedDrives:sd1"));
  assert.strictEqual(r.files, 5);
  assert.ok(!(await loadState(t.store)).files.x1);
});

test("I2: the bucket store creates the lease only if absent and takes it over only at the generation read", async () => {
  const { bucketStore } = require("../src/state.js");
  const objs = new Map(); let gen = 0;
  const fakeStorage = { bucket: () => ({ file: (name) => ({
    async download() { if (!objs.has(name)) throw Object.assign(new Error("nf"), { code: 404 }); return [Buffer.from(objs.get(name).text)]; },
    async getMetadata() { if (!objs.has(name)) throw Object.assign(new Error("nf"), { code: 404 }); return [{ generation: String(objs.get(name).gen) }]; },
    async save(text, o) {
      const want = o && o.preconditionOpts && o.preconditionOpts.ifGenerationMatch, cur = objs.has(name) ? objs.get(name).gen : 0;
      if (want !== undefined && want !== cur) throw Object.assign(new Error("precondition"), { code: 412 });
      objs.set(name, { text, gen: ++gen });
    },
    async delete() { objs.delete(name); }
  }) }) };
  const store = bucketStore("b", fakeStorage);
  assert.ok(await store.putIf("lease.json", { a: 1 }, 0));
  assert.strictEqual(await store.putIf("lease.json", { b: 1 }, 0), false);
  const cur = await store.getGen("lease.json");
  assert.deepStrictEqual(cur.value, { a: 1 });
  assert.ok(await store.putIf("lease.json", { c: 1 }, cur.gen));
  assert.strictEqual(await store.putIf("lease.json", { d: 1 }, cur.gen), false);
  await store.del("lease.json");
  assert.strictEqual(await store.get("lease.json"), null);
});
