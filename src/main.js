#!/usr/bin/env node
// CleanByte cloud scanner. Usage: node src/main.js check | full
// Exit codes: 0 done (or nothing to do: another run was working), 2 setup problem, 3 Google or Dropbox problem, 4 the
// CleanByte server refused (nothing new was saved), 5 stopped because another run took over (nothing saved).
// With several sources (CB_SOURCES=google,dropbox) a source that fails does not stop the other: the run ends with the
// exit code of the first source that failed.
"use strict";
const { ScannerError } = require("./errors");
const { loadConfig } = require("./config");
const { createSupabase } = require("./supabase");
const { bucketStore, folderStore, prefixStore } = require("./state");
const { run } = require("./scan");

// A run that lost its lease to another run stopped part-way: a distinct code so it shows in Cloud Run's job history.
function exitCodeFor(summary) { return summary && summary.mode === "stopped" ? 5 : (summary && summary.exitCode) || 0; }

// One reader per configured source, in the order google, dropbox. A reader is built only for a configured source, so a
// google-only scanner never runs Dropbox code. Dropbox keeps its state under "dropbox/" in the same store.
const MAKE = {
  google: (config) => require("./google").createGoogle({ credentials: config.saKey, subject: config.adminEmail, serviceAccount: config.serviceAccount }),
  dropbox: (config) => require("./dropbox").createDropbox({ refreshToken: config.dropboxToken, appKey: config.dropboxAppKey, root: config.dropboxRoot })
};
function sourcesFor(config, store, make) {
  make = make || MAKE;
  const list = [];
  for (const name of config.sources || ["google"]) {
    if (name === "google") list.push({ name, reader: make.google(config), store });
    else if (name === "dropbox") list.push({ name, reader: make.dropbox(config), store: prefixStore(store, "dropbox/") });
  }
  return list;
}

function log(msg) { console.log(new Date().toISOString() + " " + msg); }
// A source that failed while another still ran: stderr, so Cloud Run shows it as an error.
function logError(msg) { console.error(new Date().toISOString() + " " + msg); }

async function main(argv, env) {
  const mode = argv[2] || "check";
  if (mode !== "check" && mode !== "full") { console.error("Use: node src/main.js check | full"); return 2; }
  try {
    const config = await loadConfig(env);
    log("Scanner key fingerprint: " + config.signFpr + " (an Admin compares it with CleanByte, People and roles, before approving this scanner).");
    const store = config.stateBucket ? bucketStore(config.stateBucket) : folderStore(config.stateDir);
    const sources = sourcesFor(config, store);
    const supabase = createSupabase({ url: config.supabaseUrl, publishableKey: config.publishableKey, token: config.token, log });
    return exitCodeFor(await run({ config, sources, supabase, store, log, logError }, { mode }));
  } catch (e) {
    if (e instanceof ScannerError) { console.error(e.message); return e.exitCode; }
    console.error("Unexpected problem: " + (e && e.message ? e.message : "unknown") + ".");
    return 1;
  }
}

if (require.main === module) main(process.argv, process.env).then((code) => { process.exitCode = code; });
module.exports = { main, exitCodeFor, sourcesFor };
