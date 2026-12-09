"use strict";
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const F = require("../testkit/fakes.js");
const { run, NOT_APPROVED } = require("../src/scan.js");
const { createSupabase } = require("../src/supabase.js");
const { memoryStore } = require("../src/state.js");
const { loadState } = require("../src/statefiles.js");

const NOW = Date.parse("2026-12-05T08:00:00.000Z");

async function setup(o) {
  o = o || {};
  const w = await F.world(), srv = F.server(w), g = F.google(), store = memoryStore(), logs = [];
  srv.map = await F.envelope(w, o.map);
  const supabase = createSupabase({ url: "https://db.example", publishableKey: "pk", token: "x".repeat(43), fetch: srv.fetch, sleep: async () => {}, baseWait: 1 });
  const deps = { config: F.config(w), google: g, supabase, store, log: (m) => logs.push(m), now: () => NOW };
  return { w, srv, g, store, logs, deps, go: (mode, extra) => run(Object.assign({}, deps, extra || {}), { mode }) };
}
function names(items) { return items.map((i) => i.name).sort(); }
function allPut(srv) { return srv.puts.flat(); }

test("full pass writes every chunk signed and sealed", async () => {
  const t = await setup();
  const r = await t.go("full");
  assert.strictEqual(r.mode, "full");
  assert.deepStrictEqual(r.withheld, []);
  const items = allPut(t.srv);
  const scopes = new Set(items.map((i) => i.scope));
  for (const g of ["dept:finance", "dept:hr", "dept:unassigned", "dept:former", "dept:shared", "company"]) assert.ok(scopes.has(g), g);
  let files = 0;
  for (const it of items) {
    assert.strictEqual(it.signer, F.SCANNER);
    const box = await F.openRow(t.w, it);           // signature checked, opened with the department key
    assert.strictEqual(box.at, NOW);
    const v = JSON.parse(box.v);
    if (/\/b:/.test(it.name)) files += v.files.length;
  }
  assert.strictEqual(files, 6);
  const fin = items.find((i) => i.name === "scan-google/dept:finance/b:");
  const v = JSON.parse((await F.openRow(t.w, fin)).v);
  assert.deepStrictEqual(v.files.map((x) => x.name).sort(), ["Invoice 2025.pdf", "notes.tmp"]);
  assert.strictEqual(v.files.find((x) => x.id === "a1").email, "alice@co.example");
  assert.strictEqual(v.files.find((x) => x.id === "a1").path, "CleanByte test folder / Finance stuff");
  const former = JSON.parse((await F.openRow(t.w, items.find((i) => i.name === "scan-google/dept:former/b:"))).v);
  assert.deepStrictEqual(former.files.map((x) => x.id), ["a5"]);   // suspended in the directory = former staff
  const hr = JSON.parse((await F.openRow(t.w, items.find((i) => i.name === "scan-google/dept:hr/b:"))).v);
  assert.strictEqual(hr.findings[0].keptInOtherGroup, true);        // the kept copy is in finance: referenced by id only
  assert.ok(!JSON.stringify(hr).includes("Invoice 2025.pdf"));
  const status = JSON.parse((await F.openRow(t.w, items.find((i) => i.name === "scan-status-google"))).v);
  assert.strictEqual(status.by, "scanner");
  assert.strictEqual(status.groups["dept:finance"].files, 2);
  assert.ok(t.store.peek("state/meta.json").tokens["admin@co.example"]);
});

test("check applies 3 changes and rewrites only touched chunks", async () => {
  const t = await setup();
  await t.go("full");
  t.srv.puts.length = 0;
  t.g.pending["admin@co.example"] = [
    { fileId: "a3", removed: false, file: F.f("a3", "notes final.txt", "alice@co.example", { size: "70", mimeType: "text/plain" }) },
    { fileId: "a7", removed: false, file: F.f("a7", "Budget.xlsx", "alice@co.example", { parents: ["fin1"] }) },
    { fileId: "a4", removed: true, file: null }
  ];
  const r = await t.go("check");
  assert.strictEqual(r.mode, "check");
  assert.ok(t.g.calls.includes("changes:admin@co.example:admin@co.example#1"));
  const sent = names(allPut(t.srv));
  assert.deepStrictEqual(sent, ["scan-google/dept:finance/b:", "scan-google/dept:finance/meta", "scan-google/dept:unassigned/b:",
    "scan-google/dept:unassigned/meta", "scan-status-google"]);
  const tomb = allPut(t.srv).find((i) => i.name === "scan-google/dept:unassigned/b:");
  assert.strictEqual((await F.openRow(t.w, tomb)).v, null);   // the group is empty now: tombstone
  assert.strictEqual(tomb.version, 2);
  const status = JSON.parse((await F.openRow(t.w, allPut(t.srv).find((i) => i.name === "scan-status-google"))).v);
  assert.strictEqual(status.changes.newFiles, 1);
  assert.strictEqual(status.changes.removed, 1);
  // Nothing changed: only the status is written.
  t.srv.puts.length = 0;
  await t.go("check");
  assert.deepStrictEqual(names(allPut(t.srv)), ["scan-status-google"]);
});

test("expired page token of the scan folder → the check waits for the full job (never a full pass itself)", async () => {
  const t = await setup();
  await t.go("full");
  t.g.calls.length = 0; t.g.expired = true;
  const r = await t.go("check");
  assert.strictEqual(r.waiting, "full");
  assert.ok(!t.g.calls.includes("listTree"));
  assert.ok(t.logs.some((l) => /expired/.test(l)));
  t.g.expired = false;
  assert.strictEqual((await t.go("full")).mode, "full");
});

test("new department key version picked up next run", async () => {
  const t = await setup();
  await t.go("full");
  await F.rotate(t.w, "dept:finance");
  t.g.pending["admin@co.example"] = [{ fileId: "a7", removed: false, file: F.f("a7", "Budget.xlsx", "alice@co.example") }];
  t.srv.puts.length = 0;
  const r2 = await t.go("check");
  assert.deepStrictEqual(r2.withheld, ["dept:finance"]);
  assert.ok(t.logs.some((l) => l.includes(NOT_APPROVED)));
  assert.ok(!allPut(t.srv).some((i) => i.scope === "dept:finance"));
  // The Admin refreshes the map: finance key version 2 approved.
  t.srv.map = await F.envelope(t.w, { counter: 2, versions: { "dept:finance": 2 } });
  t.srv.puts.length = 0;
  const r3 = await t.go("check");
  assert.deepStrictEqual(r3.withheld, []);
  const fin = allPut(t.srv).filter((i) => i.scope === "dept:finance");
  assert.deepStrictEqual(names(fin), ["scan-google/dept:finance/b:", "scan-google/dept:finance/meta"]);
  for (const it of fin) { assert.strictEqual(it.key_version, 2); await F.openRow(t.w, it); }
  const v = JSON.parse((await F.openRow(t.w, fin[0].name.endsWith("/b:") ? fin[0] : fin[1])).v);
  assert.ok(v.files.some((x) => x.id === "a7"));
});

test("state saved to bucket only after Supabase accepted the writes", async () => {
  const t = await setup();
  t.srv.refuse = () => ({ ok: false, code: "PT422", error: "scanner_item_refused", hint: "Item 1: name or scope not allowed." });
  await assert.rejects(t.go("full"), (e) => e.exitCode === 4);
  assert.strictEqual(t.store.peek("state/meta.json"), null);
  // Second call refused after the first was accepted: state still not saved; accepted versions are kept in the ledger.
  let n = 0;
  t.srv.refuse = () => (++n === 2 ? { ok: false, code: "PT413", error: "call_too_large" } : null);
  await assert.rejects(t.go("full", { limits: { maxItems: 3 } }), (e) => e.exitCode === 4);
  assert.strictEqual(t.store.peek("state/meta.json"), null);
  const first = t.srv.puts[t.srv.puts.length - 2].map((i) => i.scope + "|" + i.name);
  t.srv.refuse = null;
  await t.go("full", { limits: { maxItems: 3 } });   // the retry writes at the server's current version + 1, no clash
  assert.ok(t.store.peek("state/meta.json"));
  for (const k of first) assert.strictEqual(t.srv.rows[k].version, 2);
});

test("never sends file names to Supabase unsealed (inspect payloads)", async () => {
  const t = await setup();
  await t.go("full");
  t.g.pending["admin@co.example"] = [{ fileId: "a7", removed: false, file: F.f("a7", "Secret plan.xlsx", "alice@co.example") }];
  await t.go("check");
  const all = t.srv.bodies.join("\n");
  const words = ["Secret plan", "Invoice 2025", "notes.tmp", "empty.txt", "old report", "Big video", "Finance stuff", "CleanByte test folder",
    "alice@", "bob@", "carol@", "dave@", "erin@", "alice Person", "drive.example", "finance\":"];
  for (const s of words) assert.ok(!all.includes(s), "payload contains " + s);
  for (const b of t.srv.bodies) {
    const body = JSON.parse(b);
    for (const it of body.p_items || []) assert.deepStrictEqual(Object.keys(it).sort(), ["blob", "key_version", "name", "scope", "sig", "signer", "version"]);
  }
});

test("owner map with lower counter refused", async () => {
  const t = await setup({ map: { counter: 5 } });
  await t.go("full");
  t.srv.map = await F.envelope(t.w, { counter: 3 });
  t.srv.puts.length = 0;
  await assert.rejects(t.go("check"), (e) => e.exitCode === 4 && /older/.test(e.message));
  assert.strictEqual(t.srv.puts.length, 0);
});

test("map signed by a different admin key refused", async () => {
  const t = await setup();
  const other = await require("../shared/cbcrypto.js").newSigningPair();
  t.srv.map = await F.envelope(t.w, { admin: other });
  await assert.rejects(t.go("full"), (e) => e.exitCode === 4 && /not signed by the Admin/.test(e.message));
  assert.strictEqual(t.srv.puts.length, 0);
});

test("server key whose fingerprint isn't in the map not used", async () => {
  const t = await setup();
  t.srv.badKey["dept:hr"] = (await require("../shared/cbcrypto.js").newKeyPair()).publicJwk;   // same version, other key
  const r = await t.go("full");
  assert.deepStrictEqual(r.withheld, ["dept:hr"]);
  assert.ok(!allPut(t.srv).some((i) => i.scope === "dept:hr"));
  assert.ok(t.logs.some((l) => /does not match/.test(l)));
});

test("batching respects 5 MB / 200 items", async () => {
  const { batches } = require("../src/supabase.js");
  const big = Array.from({ length: 450 }, (_, i) => ({ name: "n" + i, blob: { ct: "x".repeat(i < 10 ? 1900000 : 10) } }));
  const out = batches(big);
  for (const b of out) {
    assert.ok(b.length <= 200);
    assert.ok(Buffer.byteLength(JSON.stringify(b)) <= 5000000);
  }
  assert.deepStrictEqual(out.flat().map((x) => x.name), big.map((x) => x.name));
  const t = await setup();
  await t.go("full", { limits: { maxItems: 2 } });
  assert.ok(t.srv.puts.length >= 6 && t.srv.puts.every((p) => p.length <= 2));
});

test("PT429 retried", async () => {
  const t = await setup();
  const waits = [];
  t.deps.supabase = createSupabase({ url: "https://db.example", publishableKey: "pk", token: "x".repeat(43), fetch: t.srv.fetch, sleep: async (ms) => { waits.push(ms); }, baseWait: 100 });
  t.srv.script.push({ status: 429, data: { code: "PT429", message: "rate_limited" } }, () => { throw new TypeError("network down"); }, { status: 503, data: {} });
  const r = await run(t.deps, { mode: "full" });
  assert.strictEqual(r.withheld.length, 0);
  assert.deepStrictEqual(waits, [100, 200, 400]);
  // A revoked token stops at once.
  t.srv.script.push({ status: 401, data: { code: "PT401" } });
  await assert.rejects(run(t.deps, { mode: "check" }), (e) => e.exitCode === 4 && /token/.test(e.message));
});

test("writes at the server's current version + 1 (item last written by a browser)", async () => {
  const t = await setup();
  t.srv.rows["dept:finance|scan-google/dept:finance/b:"] = { name: "scan-google/dept:finance/b:", version: 4 };
  await t.go("full");
  const it = allPut(t.srv).filter((i) => i.name === "scan-google/dept:finance/b:").pop();
  assert.strictEqual(it.version, 5);
  assert.strictEqual(t.srv.puts.length, 1);
  await F.openRow(t.w, it);
});

test("version conflict during the run: versions read again and retried once; a second conflict stops the run", async () => {
  const t = await setup();
  let once = true;
  t.srv.refuse = () => {
    if (!once) return null;
    once = false;   // a browser writes the finance chunk between our version read and our write
    t.srv.rows["dept:finance|scan-google/dept:finance/b:"] = { name: "scan-google/dept:finance/b:", version: 7 };
    return null;
  };
  await t.go("full");
  assert.strictEqual(t.srv.rows["dept:finance|scan-google/dept:finance/b:"].version, 8);
  assert.ok(t.logs.some((l) => /trying once more/.test(l)));
  // Always conflicting: exit 4, state not advanced.
  const t2 = await setup();
  t2.srv.refuse = () => ({ ok: false, code: "PT409", error: "version_conflict", hint: "Item 1: version must be 9." });
  await assert.rejects(t2.go("full"), (e) => e.exitCode === 4);
  assert.strictEqual(t2.srv.puts.length, 2);
  assert.strictEqual(t2.store.peek("state/meta.json"), null);
});

test("without a root folder: each active person read as themselves, shared drives as the admin", async () => {
  const t = await setup();
  t.deps.config.rootFolder = "";
  const r = await t.go("full");
  for (const who of ["admin@co.example", "alice@co.example", "bob@co.example", "carol@co.example", "erin@co.example"]) assert.ok(t.g.calls.includes("listOwned:" + who), who);
  assert.ok(!t.g.calls.includes("listOwned:dave@co.example"));   // suspended: cannot be read as themselves
  assert.ok(t.g.calls.includes("listSharedDrives:sd1"));
  assert.strictEqual(r.files, 5);                                    // a5 (dave, suspended) not visible on a first run
  const fin = JSON.parse((await F.openRow(t.w, allPut(t.srv).find((i) => i.name === "scan-google/dept:finance/b:"))).v);
  assert.strictEqual(fin.files.find((x) => x.id === "a1").path, "My Drive / Finance stuff");
  // Changes: a file owned by alice seen in bob's stream is not taken over by bob; a new person is read in full.
  t.g.dirUsers.push({ email: "frank@co.example" });
  t.g.files.push(F.f("a8", "Frank notes.txt", "frank@co.example", { size: "10", mimeType: "text/plain", parents: [] }));
  t.g.pending["bob@co.example"] = [{ fileId: "a1", removed: false, file: F.f("a1", "Renamed by bob view.pdf", "alice@co.example", { md5Checksum: "same", parents: ["fin1"] }) },
    { fileId: "a3", removed: true, file: null }];
  t.srv.puts.length = 0;
  const r2 = await t.go("check");
  assert.strictEqual(r2.mode, "check");
  assert.ok(t.g.calls.includes("listOwned:frank@co.example"));
  const st = await loadState(t.store);
  assert.strictEqual(st.files.a1.name, "Invoice 2025.pdf");          // bob's stream does not own a1
  assert.ok(st.files.a3);                                            // nor can it remove alice's file
  assert.ok(st.files.a8);
  assert.ok(st.tokens["frank@co.example"]);
});

test("calls paced to at most 55 per 10 minutes, counting earlier runs", async () => {
  const t = await setup();
  const waits = [];
  let clock = 100 * 60000;   // a fake clock that the waits move forward
  t.deps.supabase = createSupabase({ url: "https://db.example", publishableKey: "pk", token: "x".repeat(43), fetch: t.srv.fetch, now: () => clock,
    sleep: async (ms) => { waits.push(ms); clock += ms; }, baseWait: 1 });
  const recent = clock - 60000;
  await t.store.put("ledger.json", { v: 1, counter: 0, calls: Array.from({ length: 55 }, () => recent) });
  await run(t.deps, { mode: "full" });
  assert.strictEqual(waits.length, 1);
  assert.ok(waits[0] > 8 * 60000 && waits[0] <= 9 * 60000 + 2000, "waited " + waits[0]);
  assert.ok(t.store.peek("ledger.json").calls.length >= 2);
});

test("Drive query names are escaped", () => {
  const { quote } = require("../src/google.js");
  assert.strictEqual(quote("O'Brien \\ files"), "'O\\'Brien \\\\ files'");
});

test("scanner output reads back through the dashboard's deptscan.assemble", { skip: !fs.existsSync(path.join(__dirname, "../../assets/js/deptscan.js")) }, async () => {
  const DS = require("../../assets/js/deptscan.js");
  const t = await setup();
  await t.go("full");
  const local = {};
  for (const row of Object.values(t.srv.rows)) { const box = await F.openRow(t.w, row); if (box.v !== null) local["cb-app-live-" + row.name] = box.v; }
  const io = { get: (k) => (k in local ? local[k] : null), put: () => {}, keys: () => Object.keys(local) };
  const a = DS.assemble(io, "google");
  assert.strictEqual(a.files, 6);
  assert.strictEqual(a.status.by, "scanner");
  // The duplicated file is an invoice (a possible record), so since 2026-12-06 it is not in a delete-type "dup" plan.
  // (Showing the protected "duprec" plan in the dashboard comes with the Approvals task.)
  assert.ok(!a.plans.some((p) => p.id === "dup"));
  assert.strictEqual(a.folder, "CleanByte test folder");
});

// Billing (task 4): a full run reports the data size once; a check run never does.
test("full run reports usage once: summed bytes of all departments, 1 source", async () => {
  const t = await setup();
  await t.go("full");
  assert.strictEqual(t.srv.usage.length, 1);
  const u = t.srv.usage[0];
  assert.strictEqual(u.sources, 1);
  assert.ok(Number.isInteger(u.bytes) && u.bytes > 0);
  const st = await loadState(t.store);
  const sum = Object.values(st.files).reduce((a, f) => a + (+f.size || 0), 0);
  assert.strictEqual(u.bytes, sum);
  assert.strictEqual(u.token, "x".repeat(43));
});

test("check run does not report usage", async () => {
  const t = await setup();
  await t.go("full");
  t.srv.usage.length = 0;
  await t.go("check");
  assert.strictEqual(t.srv.usage.length, 0);
});

test("a failed usage report does not fail the full run", async () => {
  const t = await setup();
  t.srv.usageFails = true;
  const r = await t.go("full");
  assert.strictEqual(r.mode, "full");
  assert.ok(t.srv.usage.length >= 1);
  assert.ok(t.logs.some((m) => /data size for billing/.test(m)));
});

test("a hanging usage report does not hold up the run past the timeout", async () => {
  const t = await setup();
  let asked = 0;
  const sb = Object.assign({}, t.deps.supabase, { usage: () => { asked++; return new Promise(() => {}); } });
  const started = Date.now();
  const r = await t.go("full", { supabase: sb, usageTimeout: 50 });
  assert.strictEqual(r.mode, "full");
  assert.strictEqual(asked, 1);
  assert.ok(Date.now() - started < 5000);
  assert.ok(t.logs.some((m) => /no answer within/.test(m)));
});

test("a failing usage report is tried once only (no retries)", async () => {
  const t = await setup();
  t.srv.usageFails = true;
  await t.go("full");
  assert.strictEqual(t.srv.usage.length, 1);
});
