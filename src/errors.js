// Errors with the exit code the scanner ends with: 2 setup (config), 3 Google, 4 CleanByte server (Supabase) refused.
"use strict";
class ScannerError extends Error {
  constructor(exitCode, message) { super(message); this.name = "ScannerError"; this.exitCode = exitCode; }
}
const configError = (m) => new ScannerError(2, m);
const googleError = (m) => new ScannerError(3, m);
const serverError = (m) => new ScannerError(4, m);
const dropboxError = (m) => new ScannerError(3, m);
module.exports = { ScannerError, configError, googleError, dropboxError, serverError };
