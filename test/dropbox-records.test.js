"use strict";
// Final review fix (branch dropbox-scanner, 2026-12-09): a Dropbox folder an Admin confirmed as a record reaches the
// scanner in the map (keyed by lower-case path) and protects the files in it during the Dropbox pass. Fakes only.
const test = require("node:test");
const assert = require("node:assert");
const F = require("../testkit/fakes.js");
const S = require("../shared/scanmodel.js");
const R = require("../shared/records.js");
const { run } = require("../src/scan.js");
const { createSupabase } = require("../src/supabase.js");
const { memoryStore, prefixStore } = require("../src/state.js");

const NOW = Date.parse("2026-12-05T08:00:00.000Z");
const OLD = "2021-03-01T10:00:00.000Z";   // 3+ years old, inside the 10-year accounting period
const FOLDER = "application/vnd.google-apps.folder";
const OWNER = [{ displayName: "Alice Person", emailAddress: "alice@co.example" }];
const DELETING = ["delete", "keepone"];   // compress keeps records in the zip (task 7, 2026-12-09)

function tree() {
  // "Misc" and "notes.txt" are not guessed as records: only a confirmation protects them.
  return {
    folders: [{ id: "/misc", name: "Misc", mimeType: FOLDER, dp: "/Misc", parents: ["dropbox-root"], owners: OWNER }],
    files: [{ id: "id:n1", name: "notes.txt", mimeType: "text/plain", size: 4000, md5Checksum: "h-n1", createdTime: OLD, modifiedTime: OLD,
      owners: OWNER, permissions: [], webViewLink: "https://www.dropbox.com/home", dp: "/Misc/notes.txt", rev: "rev-n1", parents: ["/misc"] }]
  };
}
async function runWith(map) {
  const w = await F.world(), srv = F.server(w), store = memoryStore();
  srv.map = await F.envelope(w, map);
  const supabase = createSupabase({ url: "https://db.example", publishableKey: "pk", token: "x".repeat(43), fetch: srv.fetch, sleep: async () => {}, baseWait: 1 });
  const config = Object.assign(F.config(w), { sources: ["dropbox"], dropboxRoot: "" });
  const dbx = F.dropbox(Object.assign({ email: "alice@co.example" }, tree()));
  const deps = { config, supabase, store, sources: [{ name: "dropbox", reader: dbx, store: prefixStore(store, "dropbox/") }], log: () => {}, logError: () => {}, now: () => NOW, sleep: async () => {} };
  await run(deps, { mode: "full" });
  const items = srv.puts.flat().filter((i) => i.name === "scan-dropbox/dept:finance/b:");
  assert.ok(items.length, "finance chunk written");
  return JSON.parse((await F.openRow(w, items[items.length - 1])).v);
}
// The dashboard's view of the chunk: plans with the same record map, and the approval guard (last line of defence).
function slimToRaw(chunk) {
  return chunk.files.map((x) => ({ id: x.id, name: x.name, path: x.path, mimeType: x.mime, size: x.bytes, md5Checksum: x.md5 || undefined,
    createdTime: x.created, modifiedTime: x.modified, pids: x.pids, owners: [] }));
}
function plansOf(chunk, records) {
  return S.analyse(slimToRaw(chunk), { now: NOW, records: { maps: { x: records || {} }, periods: PERIODS, groupOf: () => "x" } }).plans;
}
function guard(chunk, records, action) {
  return R.guardFiles(slimToRaw(chunk), action, { mapOf: () => records || {}, periods: PERIODS, now: NOW });
}
const PERIODS = { accounting: 10, tax: 7, vat: 5 };

test("dropbox pass: without a confirmation the old file in /misc is ordinary waste (delete/compress offered)", async () => {
  const fin = await runWith();
  const n1 = fin.files.find((x) => x.id === "id:n1");
  assert.deepStrictEqual(n1.pids, ["/misc", "dropbox-root"]);
  assert.ok(fin.findings.some((x) => x.id === "id:n1" && x.cat === "old" && !x.prot));
  const old = plansOf(fin).find((p) => p.files.some((f) => f.id === "id:n1"));
  assert.ok(old && old.choices.indexOf("delete") >= 0 && old.choices.indexOf("compress") >= 0, "delete and compress are offered");
  assert.ok(old.deleteBlocked.indexOf("id:n1") < 0);
  for (const a of ["delete", "compress"]) assert.strictEqual(guard(fin, null, a).allowed.length, 1, a);
});

test("dropbox pass: a Dropbox folder confirmed as a record in the map protects the file (no delete; compress keeps it in the zip)", async () => {
  const MAPREC = { "/misc": { type: "accounting", admin: true } };
  const fin = await runWith({ records: { "dept:finance": MAPREC }, periods: PERIODS });
  const f1 = fin.findings.filter((x) => x.id === "id:n1");
  assert.ok(f1.length && f1.every((x) => x.prot && x.cat === "oldrec"), "listed as a record to keep, not as waste");
  const n1 = fin.files.find((x) => x.id === "id:n1");
  assert.strictEqual(n1.rec.type, "accounting");
  for (const p of plansOf(fin, MAPREC)) {
    if (DELETING.indexOf(p.type) >= 0) assert.ok(!p.files.some((x) => x.id === "id:n1"), p.id);
    if (p.files.some((x) => x.id === "id:n1")) assert.ok(p.deleteBlocked.indexOf("id:n1") >= 0, "delete blocked in " + p.id);
  }
  for (const a of DELETING) {
    const g = guard(fin, MAPREC, a);
    assert.strictEqual(g.allowed.length, 0, a); assert.strictEqual(g.blocked[0].type, "accounting");
  }
  assert.strictEqual(guard(fin, MAPREC, "compress").allowed.length, 1, "records may be compressed");
});
