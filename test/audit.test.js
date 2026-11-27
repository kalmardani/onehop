// The hash chained audit log: every kind of tampering the chain can catch, and the one it can
// only catch with a head kept elsewhere.
import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { openAudit, GENESIS, rowHash } from '../src/audit/log.js';
import { openDatabase } from '../src/sqlite.js';
import { tmpDir, rmDir } from './_helpers.js';

function entry(i, outcome = 'grant') {
  return {
    id: `dec_${String(i).padStart(22, '0')}`,
    at: new Date(1_800_000_000_000 + i * 1000).toISOString(),
    outcome,
    code: outcome === 'grant' ? 'granted' : 'user_policy',
    detail: 'test',
    sub: 'alice',
    actors: ['assistant'],
    tool: 'office.send_payment',
    args_hash: 'h'.repeat(43),
    jti: outcome === 'grant' ? `jti${i}` : null,
    exp: outcome === 'grant' ? 1_800_000_060 + i : null,
    kid: outcome === 'grant' ? 'kid1' : null,
    policy_hash: 'p'.repeat(64),
  };
}

function filled(n = 5) {
  const dir = tmpDir();
  const file = path.join(dir, 'audit.sqlite');
  const a = openAudit(file);
  for (let i = 1; i <= n; i++) a.append(entry(i, i % 2 ? 'grant' : 'deny'));
  return { dir, file, a };
}

/** Raw access that skips the triggers, as an attacker with the file would. */
function raw(file, sql) {
  const db = openDatabase(file);
  db.exec('DROP TRIGGER IF EXISTS decisions_no_update; DROP TRIGGER IF EXISTS decisions_no_delete;');
  db.exec(sql);
  db.close();
}

test('a fresh chain verifies and links to the genesis hash', () => {
  const { dir, a } = filled(3);
  try {
    const r = a.verify();
    assert.deepEqual([r.ok, r.rows], [true, 3]);
    const rows = a.list({ limit: 10 }).reverse();
    assert.equal(rows[0].prev_hash, GENESIS);
    assert.equal(rows[1].prev_hash, rows[0].row_hash);
    assert.equal(rows[0].row_hash, rowHash(GENESIS, rows[0]));
    assert.equal(a.head().row_hash, r.head);
    assert.deepEqual(a.list({ outcome: 'deny' }).map((x) => x.seq), [2]);
  } finally {
    a.close();
    rmDir(dir);
  }
});

test('the app cannot update or delete rows, the triggers stop it', () => {
  const { dir, file, a } = filled(2);
  try {
    const db = openDatabase(file);
    assert.throws(() => db.exec("UPDATE decisions SET outcome = 'grant' WHERE seq = 2"), /append only/);
    assert.throws(() => db.exec('DELETE FROM decisions WHERE seq = 1'), /append only/);
    db.close();
  } finally {
    a.close();
    rmDir(dir);
  }
});

test('an edited row is found, by its number', () => {
  const { dir, file, a } = filled(5);
  try {
    raw(file, "UPDATE decisions SET outcome = 'grant', code = 'granted', jti = 'x', exp = 1, kid = 'k' WHERE seq = 4");
    const r = a.verify();
    assert.deepEqual([r.ok, r.problem.seq, r.problem.kind], [false, 4, 'content']);
  } finally {
    a.close();
    rmDir(dir);
  }
});

test('an edit that also recomputes the row hash breaks the link of the next row', () => {
  const { dir, file, a } = filled(5);
  try {
    const rows = a.list({ limit: 10 }).reverse();
    const changed = { ...rows[1], sub: 'mallory' };
    const h = rowHash(changed.prev_hash, changed);
    raw(file, `UPDATE decisions SET sub = 'mallory', row_hash = '${h}' WHERE seq = 2`);
    const r = a.verify();
    assert.deepEqual([r.ok, r.problem.seq, r.problem.kind], [false, 3, 'link']);
  } finally {
    a.close();
    rmDir(dir);
  }
});

test('a deleted row in the middle is a gap', () => {
  const { dir, file, a } = filled(5);
  try {
    raw(file, 'DELETE FROM decisions WHERE seq = 3');
    const r = a.verify();
    assert.deepEqual([r.ok, r.problem.seq, r.problem.kind], [false, 4, 'gap']);
  } finally {
    a.close();
    rmDir(dir);
  }
});

test('two rows swapped are found', () => {
  const { dir, file, a } = filled(4);
  try {
    raw(file, 'UPDATE decisions SET seq = 100 WHERE seq = 2; UPDATE decisions SET seq = 2 WHERE seq = 3; UPDATE decisions SET seq = 3 WHERE seq = 100;');
    const r = a.verify();
    assert.equal(r.ok, false);
    assert.equal(r.problem.seq, 2);
  } finally {
    a.close();
    rmDir(dir);
  }
});

test('a damaged actors column is reported, not thrown', () => {
  const { dir, file, a } = filled(2);
  try {
    raw(file, "UPDATE decisions SET actors = 'not json' WHERE seq = 1");
    const r = a.verify();
    assert.deepEqual([r.ok, r.problem.seq], [false, 1]);
  } finally {
    a.close();
    rmDir(dir);
  }
});

test('tail truncation passes the chain alone, the kept head catches it', () => {
  const { dir, file, a } = filled(5);
  try {
    const head = a.head().row_hash;
    raw(file, 'DELETE FROM decisions WHERE seq >= 4');
    assert.equal(a.verify().ok, true, 'a shorter chain is still a valid chain');
    const r = a.verify({ expectHead: head });
    assert.deepEqual([r.ok, r.problem.kind], [false, 'truncated']);
  } finally {
    a.close();
    rmDir(dir);
  }
});

test('an older head stays valid as the log grows, appends survive a reopen', () => {
  const { dir, file, a } = filled(2);
  try {
    const head = a.head().row_hash;
    a.close();
    const b = openAudit(file);
    b.append(entry(3));
    assert.equal(b.verify({ expectHead: head }).ok, true);
    assert.equal(b.verify().rows, 3);
    b.close();
  } finally {
    rmDir(dir);
  }
});

test('a grant row needs a pass id and a deny row must not have one', () => {
  const { dir, a } = filled(0);
  try {
    assert.throws(() => a.append({ ...entry(1, 'grant'), jti: null }), /CHECK/);
    assert.throws(() => a.append({ ...entry(1, 'deny'), jti: 'x' }), /CHECK/);
    assert.equal(a.head().seq, 0, 'a failed append leaves no row');
    assert.equal(a.verify().rows, 0);
  } finally {
    a.close();
    rmDir(dir);
  }
});
