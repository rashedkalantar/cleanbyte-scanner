// The scanner's state, split into many small objects so no single JSON text gets huge (see state.js for the layout):
//   state/meta.json                    run state + {shards: {object name -> content hash}}; written last (commit point)
//   state/files/<dept>/<chunk>.json    {files: {id: file properties}, findings: ["cat|id"]} for one scan chunk
//   state/folders/<nn>.json            {folders: {id: {name, parents, driveId, owner}}}, 64 shards by folder id
// Only shards whose content changed are written; shards no longer used are deleted after the meta is saved.
// Loading reads the meta, then the shards one at a time.
"use strict";
const nodeCrypto = require("crypto");

const META = "state/meta.json", VERSION = 3, FOLDER_SHARDS = 64;

function hashOf(text) { return nodeCrypto.createHash("sha256").update(text).digest("hex"); }
function folderKey(id) {
  let h = 0x811c9dc5; const s = String(id);
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); }
  return "state/folders/" + String((h >>> 0) % FOLDER_SHARDS).padStart(2, "0") + ".json";
}
// "dept:finance", "b:0110" -> "state/files/finance/b0110.json" (dept ids are [a-z0-9_-]; no ":" in object names).
function filesKey(scope, n) { return "state/files/" + scope.replace(/^dept:/, "") + "/" + n.replace(":", "") + ".json"; }

// Returns the previous state ({...meta, files, folders, findingKeys}) or null (no state, old format, a missing shard or
// one whose hash differs from the meta:
// the run then does a full pass).
async function loadState(store) {
  const meta = await store.get(META);
  if (!meta || meta.v !== VERSION || !meta.shards) return null;
  const files = {}, folders = {}, findingKeys = [];
  for (const key of Object.keys(meta.shards).sort()) {
    const sh = await store.get(key);
    // A missing shard, or one that does not match the meta (a run stopped between writing shards and the meta):
    // the state cannot be trusted, so the run does a full pass.
    if (!sh || hashOf(JSON.stringify(sh)) !== meta.shards[key]) return null;
    if (sh.files) Object.assign(files, sh.files);
    if (sh.findings) for (const k of sh.findings) findingKeys.push(k);
    if (sh.folders) Object.assign(folders, sh.folders);
  }
  return Object.assign({}, meta, { files, folders, findingKeys });
}

// next = {meta (no shards), files {id: file}, folders {id: folder}, scopes (scanmodel build().scopes)}.
// prevShards = the previous meta's shards ({} when none).
async function saveState(store, prevShards, next) {
  const shards = {}, writes = [];
  function add(key, obj) {
    const h = hashOf(JSON.stringify(obj));
    shards[key] = h;
    if ((prevShards || {})[key] !== h) writes.push([key, obj]);
  }
  for (const g of Object.keys(next.scopes).sort()) {
    for (const c of next.scopes[g].chunks) {
      const files = {};
      for (const r of c.files) if (next.files[r.id]) files[r.id] = next.files[r.id];
      add(filesKey(g, c.n), { files, findings: c.findings.map((x) => x.cat + "|" + x.id) });
    }
  }
  const byShard = {};
  for (const id of Object.keys(next.folders).sort()) { const k = folderKey(id); (byShard[k] = byShard[k] || {})[id] = next.folders[id]; }
  for (const k of Object.keys(byShard).sort()) add(k, { folders: byShard[k] });
  for (const [k, obj] of writes) await store.put(k, obj);
  await store.put(META, Object.assign({}, next.meta, { v: VERSION, shards }));
  for (const k of Object.keys(prevShards || {})) if (!shards[k]) await store.del(k);
  return { written: writes.length, shards: Object.keys(shards).length };
}

module.exports = { loadState, saveState, filesKey, folderKey, META, VERSION };
