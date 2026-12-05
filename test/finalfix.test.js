"use strict";
// Final whole-branch review (part 2) fix wave: I1 repair rows the browser overwrote, I2 a check never does a full pass
// and a killed check cannot block checking, I3 shared drives without a list in the map.
const test = require("node:test");
const assert = require("node:assert");
const F = require("../testkit/fakes.js");
const { run } = require("../src/scan.js");
const { createSupabase } = require("../src/supabase.js");
const { memoryStore } = require("../src/state.js");
const { loadState } = require("../src/statefiles.js");
const leases = require("../src/lease.js");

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
const names = (items) => items.map((i) => i.name).sort();

test("I1: a chunk the browser overwrote (or cleared) is written again by the next check", async () => {
  const t = await setup();
  await t.go("full");
  const key = "dept:finance|scan-google/dept:finance/b:";
  const before = t.srv.rows[key].version;
  // A browser "Scan again" / "Clear results" writes the row on top (same name, next version).
  t.srv.rows[key] = Object.assign({}, t.srv.rows[key], { version: before + 1, signer: "browser" });
  t.srv.puts.length = 0;
  await t.go("check");
  const sent = allPut(t.srv).filter((i) => i.name === "scan-google/dept:finance/b:");
  assert.strictEqual(sent.length, 1, "overwritten chunk not repaired");
  assert.strictEqual(sent[0].version, before + 2);
  const v = JSON.parse((await F.openRow(t.w, sent[0])).v);
  assert.deepStrictEqual(v.files.map((x) => x.id).sort(), ["a1", "a3"]);
  // Repaired: the next check sends only the status again.
  t.srv.puts.length = 0;
  await t.go("check");
  assert.deepStrictEqual(names(allPut(t.srv)), ["scan-status-google"]);
});

test("I1: state from before this fix (no record of written versions) resends each chunk once", async () => {
  const t = await setup();
  await t.go("full");
  const meta = t.store.peek("state/meta.json");
  delete meta.wrote;
  await t.store.put("state/meta.json", meta);
  t.srv.puts.length = 0;
  await t.go("check");
  assert.ok(allPut(t.srv).length > 1);
  t.srv.puts.length = 0;
  await t.go("check");
  assert.deepStrictEqual(names(allPut(t.srv)), ["scan-status-google"]);
});

test("I2: a check with no state does nothing and leaves the work to the full job", async () => {
  const t = await setup();
  const r = await t.go("check");
  assert.strictEqual(r.mode, "check");
  assert.strictEqual(r.waiting, "full");
  assert.strictEqual(t.srv.puts.length, 0);
  assert.ok(!t.g.calls.includes("listTree"));
  assert.strictEqual(t.store.peek("state/meta.json"), null);
  assert.ok(t.logs.some((l) => /full pass/.test(l)));
  assert.strictEqual(t.store.peek("lease.json").expires, 0);   // released
});

test("I2: an expired changes token of the admin (or the scan folder) waits for the full job", async () => {
  const t = await setup();
  await t.go("full");
  const metaBefore = JSON.stringify(t.store.peek("state/meta.json"));
  t.g.calls.length = 0; t.g.expired = true; t.srv.puts.length = 0;
  const r = await t.go("check");
  assert.strictEqual(r.waiting, "full");
  assert.ok(!t.g.calls.includes("listTree"));
  assert.strictEqual(t.srv.puts.length, 0);
  assert.strictEqual(JSON.stringify(t.store.peek("state/meta.json")), metaBefore);
  assert.ok(t.logs.some((l) => /expired/.test(l)));
});

test("I2: one person's expired token re-reads only that person, and drops their files that are gone", async () => {
  const t = await setup();
  t.deps.config.rootFolder = "";
  await t.go("full");
  // alice deleted a3 while her token was expiring; Google refuses her old token.
  t.g.files = t.g.files.filter((f) => f.id !== "a3");
  const changes = t.g.changes;
  t.g.changes = async (who, token) => { if (who === "alice@co.example") { const e = new Error("expired"); e.expiredToken = true; throw e; } return changes(who, token); };
  t.g.calls.length = 0;
  const r = await t.go("check");
  assert.strictEqual(r.mode, "check");
  assert.ok(!r.waiting);
  assert.ok(t.g.calls.includes("listOwned:alice@co.example"));
  assert.ok(!t.g.calls.includes("listOwned:bob@co.example"));
  const st = await loadState(t.store);
  assert.ok(!st.files.a3, "a file gone from alice's Drive stays");
  assert.ok(st.files.a1);
  assert.ok(st.tokens["alice@co.example"]);
});

test("I2: a check holds a short lease, so a killed check blocks checking for minutes, not half an hour", async () => {
  assert.ok(leases.CHECK_TTL <= 10 * 60000, "check lease too long");
  assert.ok(leases.CHECK_TTL < 15 * 60000);   // shorter than the check job's timeout
  const t = await setup();
  await t.go("full");
  let seen = null;
  const put = t.store.putIf;
  t.store.putIf = async (k, v, gen) => { if (k === "lease.json" && !seen && v.expires) seen = v.expires - NOW; return put.call(t.store, k, v, gen); };
  await t.go("check");
  assert.strictEqual(seen, leases.CHECK_TTL);
});

test("I2: the full job takes over a lease held by a check (the check then stops without saving)", async () => {
  const t = await setup();
  await t.store.put("lease.json", { holder: "a-check", mode: "check", started: NOW, expires: NOW + 5 * 60000 });
  const r = await t.go("full");
  assert.strictEqual(r.mode, "full");
  assert.ok(t.store.peek("state/meta.json"));
  // A full run's lease is never taken over by a check.
  await t.store.put("lease.json", { holder: "a-full", mode: "full", started: NOW, expires: NOW + 20 * 60000 });
  assert.strictEqual((await t.go("check")).mode, "skipped");
});

test("I2: a check whose lease was taken over does not save its state", async () => {
  const t = await setup();
  await t.go("full");
  t.g.pending["admin@co.example"] = [{ fileId: "a7", removed: false, file: F.f("a7", "Budget.xlsx", "alice@co.example") }];
  const metaBefore = JSON.stringify(t.store.peek("state/meta.json"));
  // The full job takes the lease while the check is sending.
  const put = t.deps.supabase.put;
  t.deps.supabase.put = async (items) => {
    const res = await put(items);
    const cur = await t.store.getGen("lease.json");
    await t.store.putIf("lease.json", { holder: "the-full", mode: "full", started: NOW, expires: NOW + 30 * 60000 }, cur.gen);
    return res;
  };
  const r = await t.go("check");
  assert.strictEqual(r.mode, "stopped");
  assert.strictEqual(JSON.stringify(t.store.peek("state/meta.json")), metaBefore);
});

test("I3: with no shared drive list in the map, every shared drive the admin account can see is read", async () => {
  const t = await setup({ map: { noDrives: true } });
  t.deps.config.rootFolder = "";
  t.g.files.push(F.f("x1", "Other drive file.pdf", "erin@co.example", { driveId: "sd9" }));
  const r = await t.go("full");
  assert.ok(t.g.calls.includes("listAllSharedDrives"));
  assert.strictEqual(r.files, 6);
  const st = await loadState(t.store);
  assert.ok(st.files.x1 && st.files.a6);
  const shared = allPut(t.srv).find((i) => i.name === "scan-google/dept:shared/b:");
  const v = JSON.parse((await F.openRow(t.w, shared)).v);
  assert.deepStrictEqual(v.files.map((x) => x.id).sort(), ["a6", "x1"]);
  // A change in any shared drive is taken by the admin's stream.
  t.g.pending["admin@co.example"] = [{ fileId: "x2", removed: false, file: F.f("x2", "New drive file.pdf", "erin@co.example", { driveId: "sd7" }) }];
  await t.go("check");
  assert.ok((await loadState(t.store)).files.x2);
});
