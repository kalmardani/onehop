// Replay stores. `consume(jti, exp)` returns true the first time a pass id is seen and false
// every time after. Entries are kept until the pass has expired plus the clock skew, then pruned.
import { openDatabase } from '../sqlite.js';

/** In process store. Right for a single tool server process. */
export function memoryReplayStore({ now = Date.now, maxEntries = 1_000_000 } = {}) {
  const seen = new Map();
  let lastPrune = 0;
  function prune(t) {
    if (t - lastPrune < 1000 && seen.size < maxEntries) return;
    lastPrune = t;
    for (const [k, until] of seen) if (until <= t) seen.delete(k);
  }
  return {
    kind: 'memory',
    consume(jti, keepUntilMs) {
      const t = now();
      prune(t);
      if (seen.has(jti)) return false;
      // Fail closed when full of live entries, never forget a live pass to make room.
      if (seen.size >= maxEntries) throw new Error('replay store is full');
      seen.set(jti, keepUntilMs);
      return true;
    },
    size: () => seen.size,
    close() {},
  };
}

/** SQLite store, for several processes that verify passes for the same tools. */
export function sqliteReplayStore(file, { now = Date.now } = {}) {
  const db = openDatabase(file);
  db.exec('CREATE TABLE IF NOT EXISTS used_passes (jti TEXT PRIMARY KEY, keep_until INTEGER NOT NULL)');
  const insert = db.prepare('INSERT OR IGNORE INTO used_passes (jti, keep_until) VALUES (?, ?)');
  const prune = db.prepare('DELETE FROM used_passes WHERE keep_until <= ?');
  const count = db.prepare('SELECT count(*) AS n FROM used_passes');
  let lastPrune = 0;
  return {
    kind: 'sqlite',
    consume(jti, keepUntilMs) {
      const t = now();
      if (t - lastPrune > 10_000) {
        prune.run(t);
        lastPrune = t;
      }
      // The primary key makes the insert the atomic test and set.
      return Number(insert.run(jti, keepUntilMs).changes) === 1;
    },
    size: () => Number(count.get().n),
    close() {
      db.close();
    },
  };
}
