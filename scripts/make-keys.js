// Makes the scanner's two key pairs on your own computer (or in Cloud Shell).
//   node scripts/make-keys.js
// Writes scanner-signing.key and scanner-seal.key (private: put them in Secret Manager, then delete the files) and
// prints the two PUBLIC keys and their fingerprints, which you give to CleanByte when you add the scanner.
"use strict";
const fs = require("fs");
const C = require("../shared/cbcrypto.js");

(async () => {
  for (const f of ["scanner-signing.key", "scanner-seal.key"]) if (fs.existsSync(f)) { console.error(f + " already exists: not overwritten."); process.exit(2); }
  const sign = await C.newSigningPair(), seal = await C.newKeyPair();
  fs.writeFileSync("scanner-signing.key", C.b64(await C.exportPrivate(sign.privateKey)), { mode: 0o600 });
  fs.writeFileSync("scanner-seal.key", C.b64(await C.exportPrivate(seal.privateKey)), { mode: 0o600 });
  console.log("Private keys written to scanner-signing.key and scanner-seal.key (keep them secret).");
  console.log("Public signing key:  " + JSON.stringify(sign.publicJwk));
  console.log("  fingerprint:       " + (await C.fingerprint(sign.publicJwk)));
  console.log("Public seal key:     " + JSON.stringify(seal.publicJwk));
  console.log("  fingerprint:       " + (await C.fingerprint(seal.publicJwk)));
})();
