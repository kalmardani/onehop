// Broker and verifier. One test per row of the verifier decision table, plus the boundaries of
// the time checks (the trace table in DEVELOPER.md uses the same numbers).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { sign as edSign } from 'node:crypto';
import { createVerifier, VerifyError } from '../src/verify/verifier.js';
import { memoryReplayStore, sqliteReplayStore } from '../src/verify/replay.js';
import { verifyToolCall, PASS_META_KEY } from '../src/verify/mcp.js';
import { createBroker, BrokerError } from '../src/broker/broker.js';
import { decodePass, encodeSegment } from '../src/token/jwt.js';
import { argsHash } from '../src/canonical.js';
import { rotateKeys, retireKey, loadSigner } from '../src/keys/keyring.js';
import { randomId } from '../src/ids.js';
import { world, PAY, rmDir } from './_helpers.js';

const AUD = 'office.send_payment';

/** Re-sign a real pass with the real key after changing header or claims. */
function craft(w, { header = {}, claims = {}, drop = [] } = {}) {
  const r = w.issue();
  const d = decodePass(r.pass);
  const h = { ...d.header, ...header };
  const c = { ...d.claims, jti: randomId(), ...claims };
  for (const k of drop) delete c[k];
  const input = `${encodeSegment(h)}.${encodeSegment(c)}`;
  return `${input}.${Buffer.from(edSign(null, Buffer.from(input), w.signer.privateKey)).toString('base64url')}`;
}

function code(fn) {
  try {
    fn();
  } catch (err) {
    if (err instanceof VerifyError) return err.code;
    throw err;
  }
  return 'accepted';
}

test('an honest pass verifies once and carries user, chain, tool and decision', () => {
  const w = world();
  try {
    const r = w.issue();
    assert.equal(r.granted, true);
    const c = w.verifier.verify(r.pass, { audience: AUD, args: { ...PAY } });
    assert.deepEqual([c.sub, c.actors, c.tool, c.decision, c.iss], ['alice', ['assistant'], AUD, r.decision, 'onehop:test']);
    assert.equal(c.exp - c.iat, 60);
    assert.ok(Object.isFrozen(c));
    assert.equal(code(() => w.verifier.verify(r.pass, { audience: AUD, args: { ...PAY } })), 'replayed');
  } finally {
    w.close();
  }
});

test('verifier decision table, envelope and header rows', () => {
  const w = world();
  try {
    const v = (t) => code(() => w.verifier.verify(t, { audience: AUD, args: PAY }));
    assert.equal(v(undefined), 'missing_pass');
    assert.equal(v(''), 'missing_pass');
    assert.equal(v('not.a.pass!'), 'malformed');
    assert.equal(v(craft(w, { header: { alg: 'ES256' } })), 'alg_not_allowed');
    assert.equal(v(craft(w, { header: { alg: 'none' } })), 'alg_not_allowed');
    assert.equal(v(craft(w, { header: { crit: ['exp'] } })), 'crit_unsupported');
    assert.equal(v(craft(w, { header: { jku: 'https://evil.example/jwks' } })), 'bad_header');
    assert.equal(v(craft(w, { header: { typ: 'JWT' } })), 'bad_header');
  } finally {
    w.close();
  }
});

test('verifier decision table, claim set rows', () => {
  const w = world();
  try {
    const v = (t) => code(() => w.verifier.verify(t, { audience: AUD, args: PAY }));
    assert.equal(v(craft(w, { claims: { scope: '*' } })), 'bad_claims', 'an extra claim');
    assert.equal(v(craft(w, { drop: ['decision'] })), 'bad_claims', 'a missing claim');
    assert.equal(v(craft(w, { drop: ['act'] })), 'bad_claims', 'no actor chain');
    assert.equal(v(craft(w, { claims: { aud: [AUD, 'office.send_email'] } })), 'bad_claims', 'aud must be one tool');
    assert.equal(v(craft(w, { claims: { exp: '9999999999' } })), 'bad_claims');
    assert.equal(v(craft(w, { claims: { iss: 'someone-else' } })), 'unknown_issuer');
    assert.equal(v(craft(w, { header: { kid: 'AAAA' } })), 'unknown_key');
    assert.equal(v(craft(w, { claims: { act: { sub: 'a', act: { sub: 'a' } } } })), 'bad_actor_chain');
    assert.equal(v(craft(w, { claims: { act: { sub: 'alice' } } })), 'bad_actor_chain', 'the user as its own agent');
    assert.equal(v(craft(w, { claims: { act: { sub: 'x', role: 'admin' } } })), 'bad_actor_chain');
  } finally {
    w.close();
  }
});

test('time checks at their boundaries, 5 s skew, 60 s lifetime', () => {
  const w = world();
  try {
    const t0 = Math.floor(w.time.t / 1000);
    const at = (sec, token) => {
      w.time.t = sec * 1000;
      return code(() => w.verifier.verify(token, { audience: AUD, args: PAY }));
    };
    assert.equal(at(t0 + 64, craft(w)), 'accepted', 'exp + 4 is still inside the skew');
    w.time.t = t0 * 1000;
    assert.equal(at(t0 + 65, craft(w)), 'expired', 'exp + 5 is out');
    w.time.t = t0 * 1000;
    assert.equal(at(t0 - 5, craft(w)), 'accepted', 'issued 5 s ahead of this clock is fine');
    w.time.t = t0 * 1000;
    assert.equal(at(t0 - 6, craft(w)), 'not_yet_valid');
    w.time.t = t0 * 1000;
    assert.equal(at(t0, craft(w, { claims: { exp: t0 + 301 } })), 'lifetime_too_long');
    w.time.t = t0 * 1000;
    assert.equal(at(t0, craft(w, { claims: { exp: t0 } })), 'lifetime_too_long', 'zero lifetime');
  } finally {
    w.close();
  }
});

test('audience, subject, actor allowlist and arguments', () => {
  const w = world();
  try {
    const p = () => w.issue().pass;
    assert.equal(code(() => w.verifier.verify(p(), { audience: 'office.send_email', args: PAY })), 'wrong_audience');
    assert.equal(code(() => w.verifier.verify(p(), { audience: AUD, args: PAY, subject: 'bob' })), 'wrong_subject');
    assert.equal(code(() => w.verifier.verify(p(), { audience: AUD, args: PAY, subject: 'alice' })), 'accepted');
    assert.equal(code(() => w.verifier.verify(p(), { audience: AUD, args: { ...PAY, amount: 121 } })), 'args_mismatch');
    assert.equal(code(() => w.verifier.verify(p(), { audience: AUD, args: { ...PAY, extra: true } })), 'args_mismatch');
    assert.equal(code(() => w.verifier.verify(p(), { audience: AUD, args: { amount: NaN } })), 'args_mismatch');
    const strict = createVerifier({ trust: [w.jwks], allowedActors: ['payments-bot'], now: w.now });
    assert.equal(code(() => strict.verify(p(), { audience: AUD, args: PAY })), 'actor_not_allowed');
    assert.throws(() => w.verifier.verify(p(), { args: PAY }), /needs the tool id/);
  } finally {
    w.close();
  }
});

test('a pass shown with edited arguments is not burned, the honest call still works', () => {
  const w = world();
  try {
    const r = w.issue();
    assert.equal(code(() => w.verifier.verify(r.pass, { audience: AUD, args: { ...PAY, amount: 4900 } })), 'args_mismatch');
    assert.equal(code(() => w.verifier.verify(r.pass, { audience: 'office.send_email', args: PAY })), 'wrong_audience');
    assert.equal(code(() => w.verifier.verify(r.pass, { audience: AUD, args: PAY })), 'accepted');
  } finally {
    w.close();
  }
});

test('inspect checks without burning, and says what it did not check', () => {
  const w = world();
  try {
    const r = w.issue();
    const i = w.verifier.inspect(r.pass);
    assert.deepEqual(i.checked, { audience: false, args: false, replay: false });
    assert.equal(i.tool, AUD);
    assert.equal(code(() => w.verifier.inspect(r.pass, { audience: AUD, args: { amount: 1 } })), 'args_mismatch');
    assert.equal(code(() => w.verifier.verify(r.pass, { audience: AUD, args: PAY })), 'accepted');
  } finally {
    w.close();
  }
});

test('verifier configuration is strict', () => {
  const w = world();
  try {
    assert.throws(() => createVerifier({ trust: [w.jwks], algorithms: ['EdDSA', 'HS256'] }), /EdDSA only/);
    assert.throws(() => createVerifier({ trust: [w.jwks], algorithms: ['RS256'] }), /EdDSA only/);
    assert.throws(() => createVerifier({ trust: [w.jwks], issuers: ['other'] }), /no key set/);
    assert.throws(() => createVerifier({ trust: [w.jwks], clockSkewSec: 600 }), /clock skew/);
    const only = createVerifier({ trust: [w.jwks], issuers: ['onehop:test'], now: w.now });
    assert.equal(code(() => only.verify(w.issue().pass, { audience: AUD, args: PAY })), 'accepted');
  } finally {
    w.close();
  }
});

test('rotation: a pass signed with the previous key still verifies, a retired key does not', () => {
  const w = world();
  try {
    const before = w.issue().pass;
    rotateKeys(w.keys);
    const fresh = createVerifier({ trust: [w.jwks], now: w.now });
    assert.equal(code(() => fresh.verify(before, { audience: AUD, args: PAY })), 'accepted');
    const old = decodePass(before).header.kid;
    retireKey(w.keys, old);
    const after = createVerifier({ trust: [w.jwks], now: w.now });
    assert.equal(code(() => after.verify(w.issue().pass, { audience: AUD, args: PAY })), 'unknown_key', 'the broker in this test still signs with the old key');
    const b2 = createBroker({ policy: w.policy, signer: loadSigner(w.keys), audit: w.audit, now: w.now });
    const p2 = b2.issue({ sub: 'alice', actors: ['assistant'], tool: AUD, args: PAY }).pass;
    assert.notEqual(decodePass(p2).header.kid, old);
    assert.equal(code(() => after.verify(p2, { audience: AUD, args: PAY })), 'accepted');
  } finally {
    w.close();
  }
});

test('broker: denies carry a decision id and no pass, ttl is bounded', () => {
  const w = world();
  try {
    const d = w.issue({ args: { ...PAY, amount: 900 } });
    assert.equal(d.granted, false);
    assert.equal(d.pass, undefined);
    assert.match(d.decision, /^dec_/);
    assert.equal(w.issue({ args: { a: () => 1 } }).code, 'bad_args');
    assert.equal(w.issue({ actors: ['assistant', 'assistant'] }).code, 'unknown_agent');
    assert.equal(w.issue({ actors: 'assistant' }).code, 'unknown_agent');
    assert.throws(() => w.broker.issue({ sub: 'alice', actors: ['assistant'], tool: AUD, args: PAY, ttlSec: 301 }), BrokerError);
    assert.throws(() => createBroker({ policy: w.policy, signer: w.signer, audit: w.audit, ttlSec: 0 }), BrokerError);
    const short = w.broker.issue({ sub: 'alice', actors: ['assistant'], tool: AUD, args: PAY, ttlSec: 5 });
    const c = decodePass(short.pass).claims;
    assert.equal(c.exp - c.iat, 5);
    assert.equal(c.args_hash, argsHash(PAY));
  } finally {
    w.close();
  }
});

test('broker fails closed: no audit row means no pass', () => {
  const w = world();
  try {
    const broken = createBroker({ policy: w.policy, signer: w.signer, audit: { append: () => { throw new Error('disk full'); } } });
    assert.throws(() => broken.issue({ sub: 'alice', actors: ['assistant'], tool: AUD, args: PAY }), /disk full/);
  } finally {
    w.close();
  }
});

test('replay stores: memory and SQLite, shared by two verifiers on one file', () => {
  const w = world();
  try {
    const file = path.join(w.dir, 'used.sqlite');
    const s1 = sqliteReplayStore(file);
    const s2 = sqliteReplayStore(file);
    const v1 = createVerifier({ trust: [w.jwks], replayStore: s1, now: w.now });
    const v2 = createVerifier({ trust: [w.jwks], replayStore: s2, now: w.now });
    const p = w.issue().pass;
    assert.equal(code(() => v1.verify(p, { audience: AUD, args: PAY })), 'accepted');
    assert.equal(code(() => v2.verify(p, { audience: AUD, args: PAY })), 'replayed', 'a second process sees the first use');
    assert.equal(s2.size(), 1);
    s1.close();
    s2.close();
    let t = 0;
    const m = memoryReplayStore({ now: () => t, maxEntries: 2 });
    assert.equal(m.consume('a', 1000), true);
    assert.equal(m.consume('a', 1000), false);
    assert.equal(m.consume('b', 1000), true);
    assert.throws(() => m.consume('c', 1000), /full/, 'fails closed rather than forgetting a live pass');
    t = 5000;
    assert.equal(m.consume('c', 9000), true, 'expired entries are pruned');
    assert.equal(m.size(), 1);
  } finally {
    w.close();
  }
});

test('MCP helper reads the pass from _meta and builds the audience from the server name', () => {
  const w = world();
  try {
    const p = w.issue().pass;
    const params = { name: 'send_payment', arguments: { ...PAY }, _meta: { [PASS_META_KEY]: p } };
    assert.equal(verifyToolCall(w.verifier, { server: 'office', subject: 'alice' }, params).sub, 'alice');
    assert.equal(code(() => verifyToolCall(w.verifier, { server: 'office' }, { name: 'send_payment', arguments: PAY })), 'missing_pass');
    assert.equal(code(() => verifyToolCall(w.verifier, { server: 'office' }, { name: 'send_payment', arguments: PAY, _meta: { [PASS_META_KEY]: 42 } })), 'missing_pass');
    assert.equal(code(() => verifyToolCall(w.verifier, { server: 'office' }, { name: '../x', arguments: PAY, _meta: { [PASS_META_KEY]: p } })), 'wrong_audience');
  } finally {
    w.close();
  }
});

test('the audit log holds a row for every decision and no argument values', () => {
  const w = world();
  try {
    w.issue();
    w.issue({ args: { ...PAY, to: 'mallory@evil.example' } });
    const rows = w.audit.list();
    assert.equal(rows.length, 2);
    assert.deepEqual(rows.map((r) => r.outcome), ['deny', 'grant']);
    assert.deepEqual(rows[0].actors, ['assistant']);
    for (const f of ['audit.sqlite', 'audit.sqlite-wal']) {
      const file = path.join(w.dir, f);
      if (fs.existsSync(file)) assert.ok(!fs.readFileSync(file).includes(Buffer.from('mallory')), `the recipient is not stored in ${f}`);
    }
    assert.ok(fs.readFileSync(path.join(w.dir, 'audit.sqlite-wal')).includes(Buffer.from('assistant')), 'the check reads the file that holds the rows');
    assert.equal(w.audit.verify().ok, true);
  } finally {
    w.close();
    rmDir(w.dir);
  }
});
