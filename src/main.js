#!/usr/bin/env node
// CleanByte cloud scanner. Usage: node src/main.js check | full
// Exit codes: 0 done (or nothing to do: another run was working), 2 setup problem, 3 Google problem, 4 the CleanByte
// server refused (nothing new was saved), 5 stopped because another run took over (nothing saved).
"use strict";
const { ScannerError } = require("./errors");
const { loadConfig } = require("./config");
const { createSupabase } = require("./supabase");
const { bucketStore, folderStore } = require("./state");
const { run } = require("./scan");

// A run that lost its lease to another run stopped part-way: a distinct code so it shows in Cloud Run's job history.
function exitCodeFor(summary) { return summary && summary.mode === "stopped" ? 5 : 0; }

function log(msg) { console.log(new Date().toISOString() + " " + msg); }

async function main(argv, env) {
  const mode = argv[2] || "check";
  if (mode !== "check" && mode !== "full") { console.error("Use: node src/main.js check | full"); return 2; }
  try {
    const config = await loadConfig(env);
    log("Scanner key fingerprint: " + config.signFpr + " (an Admin compares it with CleanByte, People and roles, before approving this scanner).");
    const store = config.stateBucket ? bucketStore(config.stateBucket) : folderStore(config.stateDir);
    const google = require("./google").createGoogle({ credentials: config.saKey, subject: config.adminEmail, serviceAccount: config.serviceAccount });
    const supabase = createSupabase({ url: config.supabaseUrl, publishableKey: config.publishableKey, token: config.token, log });
    return exitCodeFor(await run({ config, google, supabase, store, log }, { mode }));
  } catch (e) {
    if (e instanceof ScannerError) { console.error(e.message); return e.exitCode; }
    console.error("Unexpected problem: " + (e && e.message ? e.message : "unknown") + ".");
    return 1;
  }
}

if (require.main === module) main(process.argv, process.env).then((code) => { process.exitCode = code; });
module.exports = { main, exitCodeFor };
