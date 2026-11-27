// Lazy loader for node:sqlite. Only the audit log and the optional SQLite replay store need it,
// so a tool server that verifies with the memory replay store never loads it.
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
let sqlite;

export function loadSqlite() {
  if (sqlite) return sqlite;
  // node:sqlite prints an experimental warning on load in some versions. Silence only that one.
  const original = process.emitWarning;
  process.emitWarning = function (warning, ...rest) {
    const msg = typeof warning === 'string' ? warning : (warning?.message ?? '');
    if (/sqlite/i.test(msg)) return undefined;
    return original.call(process, warning, ...rest);
  };
  try {
    sqlite = require('node:sqlite');
  } catch (err) {
    const e = new Error('node:sqlite is not available. Use Node 22.13 or newer, or run Node 22.5 to 22.12 with --experimental-sqlite');
    e.code = 'NO_SQLITE';
    e.cause = err;
    throw e;
  } finally {
    process.emitWarning = original;
  }
  return sqlite;
}

/** Open a database file with the settings every onehop database uses. */
export function openDatabase(file) {
  const { DatabaseSync } = loadSqlite();
  const db = new DatabaseSync(file);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;');
  return db;
}
