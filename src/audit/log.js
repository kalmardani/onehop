// Append only audit log of every broker decision, grant or deny, in one SQLite file.
//
// Each row carries the user and the full actor chain, the tool, the argument hash (never the
// arguments), the pass id and expiry on a grant, and the hash of the policy in force. Rows are
// hash chained:
//   row_hash = SHA-256 hex of  prev_hash + "\n" + canonical JSON of the row's other columns
// and the first row links to 64 zeros. `verify` recomputes the chain and names the first row
// that does not match, which catches an edited row, a deleted row in the middle and a reordered
// pair. Removing rows from the end leaves a valid shorter chain; that is caught only by comparing
// with a head hash kept somewhere else (`expectHead`).
import { canonicalize } from '../canonical.js';
import { createHash } from 'node:crypto';
import { openDatabase } from '../sqlite.js';

export const GENESIS = '0'.repeat(64);
const PAGE = 1000;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS decisions (
  seq INTEGER PRIMARY KEY,
  id TEXT NOT NULL UNIQUE,
  at TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('grant', 'deny')),
  code TEXT NOT NULL,
  detail TEXT NOT NULL,
  sub TEXT NOT NULL,
  actors TEXT NOT NULL,
  tool TEXT NOT NULL,
  args_hash TEXT NOT NULL,
  jti TEXT,
  exp INTEGER,
  kid TEXT,
  policy_hash TEXT NOT NULL,
  prev_hash TEXT NOT NULL CHECK (length(prev_hash) = 64),
  row_hash TEXT NOT NULL UNIQUE CHECK (length(row_hash) = 64),
  CHECK ((outcome = 'grant') = (jti IS NOT NULL))
);
CREATE TRIGGER IF NOT EXISTS decisions_no_update BEFORE UPDATE ON decisions
BEGIN SELECT RAISE(ABORT, 'audit rows are append only'); END;
CREATE TRIGGER IF NOT EXISTS decisions_no_delete BEFORE DELETE ON decisions
BEGIN SELECT RAISE(ABORT, 'audit rows are append only'); END;
INSERT OR IGNORE INTO meta (key, value) VALUES ('schema', '1');
`;

/** The columns that go into the hash, in a fixed shape. */
function hashedFields(r) {
  return {
    seq: r.seq,
    id: r.id,
    at: r.at,
    outcome: r.outcome,
    code: r.code,
    detail: r.detail,
    sub: r.sub,
    actors: r.actors,
    tool: r.tool,
    args_hash: r.args_hash,
    jti: r.jti ?? null,
    exp: r.exp ?? null,
    kid: r.kid ?? null,
    policy_hash: r.policy_hash,
  };
}

export function rowHash(prevHash, fields) {
  return createHash('sha256').update(`${prevHash}\n${canonicalize(hashedFields(fields), { maxBytes: 1024 * 1024 })}`, 'utf8').digest('hex');
}

function fromDb(row) {
  let actors;
  try {
    actors = JSON.parse(row.actors);
  } catch {
    // A tampered row. Keep the raw text so the hash check reports it.
    actors = { unparsable: String(row.actors) };
  }
  return { ...row, seq: Number(row.seq), exp: row.exp === null ? null : Number(row.exp), actors };
}

export function openAudit(file) {
  const db = openDatabase(file);
  db.exec(SCHEMA);
  const last = db.prepare('SELECT seq, row_hash FROM decisions ORDER BY seq DESC LIMIT 1');
  // Node 22.5 returns an object of NULLs instead of undefined when there is no row.
  const tailRow = () => {
    const t = last.get();
    return t && t.row_hash != null ? t : null;
  };
  const insert = db.prepare(`INSERT INTO decisions
    (seq, id, at, outcome, code, detail, sub, actors, tool, args_hash, jti, exp, kid, policy_hash, prev_hash, row_hash)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);

  return {
    file,
    /**
     * Append one decision inside an immediate transaction, so two writers cannot fork the chain.
     * @returns {{seq: number, row_hash: string}}
     */
    append(entry) {
      db.exec('BEGIN IMMEDIATE');
      try {
        const tail = tailRow();
        const seq = tail ? Number(tail.seq) + 1 : 1;
        const prev = tail ? tail.row_hash : GENESIS;
        const fields = { ...entry, seq };
        const hash = rowHash(prev, fields);
        insert.run(
          seq,
          fields.id,
          fields.at,
          fields.outcome,
          fields.code,
          fields.detail,
          fields.sub,
          JSON.stringify(fields.actors),
          fields.tool,
          fields.args_hash,
          fields.jti ?? null,
          fields.exp ?? null,
          fields.kid ?? null,
          fields.policy_hash,
          prev,
          hash,
        );
        db.exec('COMMIT');
        return { seq, row_hash: hash };
      } catch (err) {
        try {
          db.exec('ROLLBACK');
        } catch {
          // The transaction is already gone.
        }
        throw err;
      }
    },
    /** Newest first. */
    list({ limit = 20, outcome } = {}) {
      const n = Math.max(1, Math.min(1000, Number(limit) || 20));
      const rows = outcome
        ? db.prepare('SELECT * FROM decisions WHERE outcome = ? ORDER BY seq DESC LIMIT ?').all(outcome, n)
        : db.prepare('SELECT * FROM decisions ORDER BY seq DESC LIMIT ?').all(n);
      return rows.map(fromDb);
    },
    head() {
      const t = tailRow();
      return t ? { seq: Number(t.seq), row_hash: t.row_hash } : { seq: 0, row_hash: GENESIS };
    },
    /**
     * Recompute the chain. `expectHead` is a row hash seen earlier; it must still be in the chain.
     * @returns {{ok: boolean, rows: number, head: string, problem: null | {seq: number, kind: string, message: string}}}
     */
    verify({ expectHead } = {}) {
      const page = db.prepare('SELECT * FROM decisions WHERE seq > ? ORDER BY seq LIMIT ?');
      let prev = GENESIS;
      let expected = 1;
      let rows = 0;
      let sawHead = expectHead === undefined || expectHead === null || expectHead === GENESIS;
      let after = 0;
      for (;;) {
        const batch = page.all(after, PAGE);
        if (batch.length === 0) break;
        for (const raw of batch) {
          const r = fromDb(raw);
          const fail = (kind, message) => ({ ok: false, rows, head: prev, problem: { seq: r.seq, kind, message } });
          if (r.seq !== expected) return fail('gap', `expected row ${expected}, found row ${r.seq}. Rows were deleted`);
          if (r.prev_hash !== prev) return fail('link', `row ${r.seq} does not link to the row before it`);
          let recomputed;
          try {
            recomputed = rowHash(prev, r);
          } catch {
            return fail('content', `row ${r.seq} cannot be hashed, its content was changed`);
          }
          if (recomputed !== r.row_hash) return fail('content', `row ${r.seq} was changed after it was written`);
          if (!sawHead && r.row_hash === expectHead) sawHead = true;
          prev = r.row_hash;
          expected++;
          rows++;
          after = r.seq;
        }
      }
      if (!sawHead) {
        return { ok: false, rows, head: prev, problem: { seq: rows, kind: 'truncated', message: 'the expected head is not in the chain. Rows were removed from the end or the log was replaced' } };
      }
      return { ok: true, rows, head: prev, problem: null };
    },
    close() {
      db.close();
    },
  };
}
