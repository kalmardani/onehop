// Pass envelope, actor chain, key files and the trust store.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { decodePass, signPass, TokenFormatError, CLAIM_KEYS } from '../src/token/jwt.js';
import { chainToAct, actToChain, checkChain, ActorChainError } from '../src/token/actor.js';
import { initKeys, rotateKeys, retireKey, listKeys, loadSigner, thumbprint, KeyError } from '../src/keys/keyring.js';
import { loadTrust, TrustError } from '../src/keys/jwks.js';
import { tmpDir, rmDir } from './_helpers.js';

test('the kid is the RFC 7638 thumbprint (RFC 8037 appendix A.3 vector)', () => {
  assert.equal(thumbprint({ kty: 'OKP', crv: 'Ed25519', x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo' }), 'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k');
  assert.throws(() => thumbprint({ kty: 'EC', crv: 'P-256', x: 'a' }), KeyError);
});

test('actor chain: array and nested act claim convert both ways', () => {
  const act = chainToAct(['assistant', 'researcher', 'summariser']);
  assert.deepEqual(act, { sub: 'summariser', act: { sub: 'researcher', act: { sub: 'assistant' } } });
  assert.deepEqual(actToChain(act), ['assistant', 'researcher', 'summariser']);
  assert.deepEqual(actToChain({ sub: 'solo' }), ['solo']);
  assert.throws(() => actToChain({ sub: 'a', act: null }), ActorChainError);
  assert.throws(() => actToChain({ sub: 'a', extra: 1 }), /unknown member/);
  assert.throws(() => actToChain('a'), ActorChainError);
  assert.throws(() => checkChain([]), /empty/);
  assert.throws(() => checkChain(['a', 'b', 'a']), /twice/);
  assert.throws(() => checkChain(['alice'], 'alice'), /user cannot appear/);
  assert.throws(() => checkChain(Array.from({ length: 9 }, (_, i) => `a${i}`)), /longer than 8/);
  assert.throws(() => checkChain(['bad name']), /malformed/);
  let deep = { sub: 'a0' };
  for (let i = 1; i < 9; i++) deep = { sub: `a${i}`, act: deep };
  assert.throws(() => actToChain(deep), /longer than 8/);
});

test('signPass fixes the header and the claim order; decodePass trusts nothing', () => {
  const { privateKey } = generateKeyPairSync('ed25519');
  const claims = { sub: 'alice', iss: 'onehop:t', act: { sub: 'a' }, aud: 'office.x', args_hash: 'h', jti: 'j', iat: 1, exp: 2, decision: 'd' };
  const t = signPass(claims, { kid: 'k1', privateKey });
  const d = decodePass(t);
  assert.deepEqual(d.header, { alg: 'EdDSA', typ: 'onehop+jwt', kid: 'k1' });
  assert.deepEqual(Object.keys(d.claims), CLAIM_KEYS);
  assert.equal(d.signature.length, 64);
  for (const bad of ['', 'a.b', 'a.b.c.d', `${t}=`, t.replace(/^./, '+'), 'eyJ.eyJ.', '.x.y', 'x'.repeat(9000)]) {
    assert.throws(() => decodePass(bad), TokenFormatError, bad.slice(0, 20));
  }
  const parts = t.split('.');
  assert.throws(() => decodePass(`${Buffer.from('[1]').toString('base64url')}.${parts[1]}.${parts[2]}`), /not a JSON object/);
});

test('keys: init, rotate keeps one previous key in the JWKS, retire removes it', () => {
  const dir = tmpDir();
  try {
    const keys = path.join(dir, 'keys');
    const s1 = initKeys(keys, 'onehop:test');
    assert.equal(s1.keys.length, 1);
    assert.throws(() => initKeys(keys, 'onehop:test'), /already exists/);
    assert.throws(() => initKeys(path.join(dir, 'k2'), 'bad issuer!'), KeyError);
    const first = s1.keys[0].kid;
    rotateKeys(keys);
    let jwks = JSON.parse(fs.readFileSync(path.join(keys, 'jwks.json'), 'utf8'));
    assert.equal(jwks.issuer, 'onehop:test');
    assert.equal(jwks.keys.length, 2);
    assert.ok(jwks.keys.every((k) => k.d === undefined), 'no private member in the public file');
    rotateKeys(keys);
    const s3 = listKeys(keys);
    assert.deepEqual(s3.keys.map((k) => k.status), ['retired', 'previous', 'active']);
    jwks = JSON.parse(fs.readFileSync(path.join(keys, 'jwks.json'), 'utf8'));
    assert.ok(!jwks.keys.some((k) => k.kid === first));
    assert.throws(() => retireKey(keys, s3.keys[2].kid), /active key cannot be retired/);
    retireKey(keys, s3.keys[1].kid);
    jwks = JSON.parse(fs.readFileSync(path.join(keys, 'jwks.json'), 'utf8'));
    assert.equal(jwks.keys.length, 1);
    assert.equal(loadSigner(keys).kid, s3.keys[2].kid);
    assert.throws(() => retireKey(keys, 'nope'), /no key/);
  } finally {
    rmDir(dir);
  }
});

test('keys.json is written with mode 0600, a damaged file is refused', { skip: process.platform === 'win32' && 'no POSIX modes on Windows' }, () => {
  const dir = tmpDir();
  try {
    initKeys(dir, 'onehop:test');
    assert.equal((fs.statSync(path.join(dir, 'keys.json')).mode & 0o777).toString(8), '600');
    const state = JSON.parse(fs.readFileSync(path.join(dir, 'keys.json'), 'utf8'));
    state.keys[0].public.x = state.keys[0].public.x.replace(/^./, (c) => (c === 'A' ? 'B' : 'A'));
    fs.writeFileSync(path.join(dir, 'keys.json'), JSON.stringify(state));
    assert.throws(() => loadSigner(dir), /kid does not match/);
    assert.throws(() => loadSigner(path.join(dir, 'missing')), /no key directory/);
  } finally {
    rmDir(dir);
  }
});

test('trust store: issuer bound key sets, private keys and kid tricks refused', () => {
  const dir = tmpDir();
  try {
    initKeys(path.join(dir, 'a'), 'issuer-a');
    initKeys(path.join(dir, 'b'), 'issuer-b');
    const trust = loadTrust([path.join(dir, 'a', 'jwks.json'), path.join(dir, 'b', 'jwks.json')]);
    assert.deepEqual([...trust.keys()].sort(), ['issuer-a', 'issuer-b']);
    const kidA = loadSigner(path.join(dir, 'a')).kid;
    assert.ok(trust.get('issuer-a').has(kidA));
    assert.ok(!trust.get('issuer-b').has(kidA), 'a key of issuer a is not a key of issuer b');

    const good = JSON.parse(fs.readFileSync(path.join(dir, 'a', 'jwks.json'), 'utf8'));
    assert.throws(() => loadTrust([{ ...good, issuer: undefined }]), /no valid issuer/);
    assert.throws(() => loadTrust([{ ...good, keys: [{ ...good.keys[0], kid: 'chosen-by-attacker' }] }]), /kid is not its thumbprint/);
    assert.throws(() => loadTrust([{ ...good, keys: [{ ...good.keys[0], alg: 'HS256' }] }]), /alg other than EdDSA/);
    assert.throws(() => loadTrust([{ ...good, keys: [{ ...good.keys[0], d: 'secret' }] }]), /contains a private key/);
    assert.throws(() => loadTrust([{ ...good, keys: [{ kty: 'RSA', n: 'x', e: 'AQAB' }] }]), /not Ed25519/);
    assert.throws(() => loadTrust([path.join(dir, 'a', 'keys.json')]), TrustError);
    assert.throws(() => loadTrust([]), /no trusted key set/);
  } finally {
    rmDir(dir);
  }
});
