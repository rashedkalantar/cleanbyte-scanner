// Where the scanner keeps its state: a Cloud Storage bucket in the client's own project (CB_STATE_BUCKET), or a folder /
// memory for local runs and tests. The state holds file properties (names, folders, owners): it never leaves the
// client's project.
//
// Objects (all JSON):
//   state/meta.json                 the run state: Drive change tokens per person, item hashes and versions, key
//                                   versions, chunk layout, and the list of shards with their hashes. Written LAST,
//                                   and only after every write of the run was accepted by the CleanByte server.
//   state/files/<dept>/<chunk>.json the files (and finding keys) of one scan chunk; only changed shards are written
//   state/folders/<nn>.json         folder names and parents, in 64 shards by folder id
//   ledger.json                     {counter, calls}: the highest scanner-map counter seen (saved as soon as a map is
//                                   accepted, so an older map is never accepted again) and the times of recent calls to
//                                   CleanByte (pacing across runs)
//   lease.json                      who is running now and until when (one run at a time; see lease.js)
//
// Store interface: get(name) -> value|null, put(name, value), del(name),
//                  getGen(name) -> {value, gen}|null, putIf(name, value, gen) -> the new generation | false
//                  (gen 0 = only if it does not exist yet; otherwise only if the object is still at that generation).
"use strict";
const fs = require("fs");
const path = require("path");

function memoryStore(initial) {
  const data = new Map(), gens = new Map();
  let g = 0;
  for (const [k, v] of Object.entries(initial || {})) { data.set(k, JSON.stringify(v)); gens.set(k, ++g); }
  return {
    writes: [],
    async get(name) { return data.has(name) ? JSON.parse(data.get(name)) : null; },
    async put(name, value) { this.writes.push(name); data.set(name, JSON.stringify(value)); gens.set(name, ++g); },
    async del(name) { data.delete(name); gens.delete(name); },
    async getGen(name) { return data.has(name) ? { value: JSON.parse(data.get(name)), gen: gens.get(name) } : null; },
    async putIf(name, value, gen) {
      const cur = gens.get(name) || 0;
      if (cur !== gen) return false;
      data.set(name, JSON.stringify(value)); gens.set(name, ++g); return g;
    },
    peek(name) { return data.has(name) ? JSON.parse(data.get(name)) : null; },
    names() { return Array.from(data.keys()).sort(); }
  };
}

// Local runs only (one process at a time): generations are the file's modification time.
function folderStore(dir) {
  fs.mkdirSync(dir, { recursive: true });
  const file = (name) => path.join(dir, name);
  async function get(name) {
    try { return JSON.parse(fs.readFileSync(file(name), "utf8")); }
    catch (e) { if (e.code === "ENOENT") return null; throw e; }
  }
  async function put(name, value) {
    const f = file(name), tmp = f + ".tmp";
    fs.mkdirSync(path.dirname(f), { recursive: true });
    fs.writeFileSync(tmp, JSON.stringify(value));
    fs.renameSync(tmp, f);
  }
  async function getGen(name) {
    const v = await get(name);
    return v === null ? null : { value: v, gen: fs.statSync(file(name)).mtimeMs || 1 };
  }
  return {
    get, put, getGen,
    async del(name) { try { fs.unlinkSync(file(name)); } catch (e) { if (e.code !== "ENOENT") throw e; } },
    async putIf(name, value, gen) {
      const cur = await getGen(name);
      if ((cur ? cur.gen : 0) !== gen) return false;
      await put(name, value); return fs.statSync(file(name)).mtimeMs || 1;
    }
  };
}

// Cloud Storage. `storage` can be passed in (tests); otherwise @google-cloud/storage is loaded here only.
// putIf uses the object generation (ifGenerationMatch), so two runs can never both take the lease.
function bucketStore(bucketName, storage) {
  if (!storage) { const { Storage } = require("@google-cloud/storage"); storage = new Storage(); }
  const bucket = storage.bucket(bucketName);
  const opts = { contentType: "application/json", resumable: false };
  return {
    async get(name) {
      try { const [buf] = await bucket.file(name).download(); return JSON.parse(buf.toString("utf8")); }
      catch (e) { if (e.code === 404) return null; throw e; }
    },
    async put(name, value) { await bucket.file(name).save(JSON.stringify(value), opts); },
    async del(name) { try { await bucket.file(name).delete(); } catch (e) { if (e.code !== 404) throw e; } },
    async getGen(name) {
      try {
        const f = bucket.file(name);
        const [meta] = await f.getMetadata();
        const [buf] = await bucket.file(name, { generation: meta.generation }).download();
        return { value: JSON.parse(buf.toString("utf8")), gen: Number(meta.generation) };
      } catch (e) { if (e.code === 404) return null; throw e; }
    },
    async putIf(name, value, gen) {
      const f = bucket.file(name);
      try { await f.save(JSON.stringify(value), Object.assign({ preconditionOpts: { ifGenerationMatch: gen } }, opts)); }
      catch (e) { if (e.code === 412 || e.code === 409) return false; throw e; }
      // The upload answer carries the new generation (in f.metadata); read it only if it is missing.
      const g2 = f.metadata && f.metadata.generation ? f.metadata.generation : (await f.getMetadata())[0].generation;
      return Number(g2);
    }
  };
}

// The same store with every object name under a prefix (Dropbox state: "dropbox/state/meta.json" and so on). Lease and
// ledger are never read through it: they stay shared and unprefixed.
function prefixStore(store, prefix) {
  const n = (name) => prefix + name;
  return {
    get: (name) => store.get(n(name)),
    put: (name, value) => store.put(n(name), value),
    del: (name) => store.del(n(name)),
    getGen: (name) => store.getGen(n(name)),
    putIf: (name, value, gen) => store.putIf(n(name), value, gen)
  };
}

module.exports = { memoryStore, folderStore, bucketStore, prefixStore };
