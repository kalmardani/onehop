// Canonical JSON and the argument hash. The expected outputs are compared as hex so escape
// sequences in the vectors cannot be changed by an editor.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { canonicalize, argsHash, CanonicalError, MAX_DEPTH } from '../src/canonical.js';

const B = String.fromCharCode(92);
const u = (h) => `${B}u${h}`;

test('the RFC 8785 sample object canonicalises to the published form', () => {
  const raw =
    `{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"${u('20ac')}$${u('000F')}${u('000a')}A'${u('0042')}${u('0022')}${u('005c')}${B}${B}${B}"${B}/",` +
    '"literals":[null,true,false]}';
  const out = canonicalize(JSON.parse(raw));
  const expected =
    '7b226c69746572616c73223a5b6e756c6c2c747275652c66616c73655d2c226e756d62657273223a5b3333333333333333332e333333333333332c31652b33302c342e352c302e3030322c31652d32375d2c22737472696e67223a22e282ac245c75303030665c6e4127425c225c5c5c5c5c222f227d';
  assert.equal(Buffer.from(out, 'utf8').toString('hex'), expected);
});

test('member names sort by UTF-16 code units, as RFC 8785 requires', () => {
  const names = ['20ac', '000d', 'fb33', '0031', 'd83d de00', '0080', '00f6'].map((h) => String.fromCharCode(...h.split(' ').map((x) => parseInt(x, 16))));
  const obj = Object.fromEntries(names.map((n, i) => [n, i]));
  // Object.keys would list "1" first (integer like names), so the order is read from the text.
  const expected = ['000d', '0031', '0080', '00f6', '20ac', 'd83d de00', 'fb33'].map((h) => String.fromCharCode(...h.split(' ').map((x) => parseInt(x, 16))));
  assert.equal(canonicalize(obj), `{${expected.map((n) => `${JSON.stringify(n)}:${obj[n]}`).join(',')}}`);
});

test('key order and whitespace of the input do not change the hash', () => {
  const a = JSON.parse('{ "b": [1, {"y": 2, "x": 1}], "a": "z" }');
  const b = JSON.parse('{"a":"z","b":[1,{"x":1,"y":2}]}');
  assert.equal(canonicalize(a), '{"a":"z","b":[1,{"x":1,"y":2}]}');
  assert.equal(argsHash(a), argsHash(b));
  assert.equal(argsHash(a), createHash('sha256').update('{"a":"z","b":[1,{"x":1,"y":2}]}').digest('base64url'));
});

test('values change the hash, and a number is not a string', () => {
  assert.notEqual(argsHash({ amount: 120 }), argsHash({ amount: 121 }));
  assert.notEqual(argsHash({ amount: 120 }), argsHash({ amount: '120' }));
  assert.notEqual(argsHash({ amount: 1 }), argsHash({ amount: true }));
  assert.equal(argsHash({ n: -0 }), argsHash({ n: 0 }));
  assert.equal(argsHash({ n: 1.0 }), argsHash({ n: 1 }));
});

test('missing arguments count as an empty object, other non objects are refused', () => {
  assert.equal(argsHash(undefined), argsHash({}));
  for (const bad of [null, [], 'x', 1, true]) assert.throws(() => argsHash(bad), CanonicalError);
});

test('anything that is not plain JSON is refused instead of changed', () => {
  const sparse = [1, , 3]; // eslint-disable-line no-sparse-arrays
  const lone = String.fromCharCode(0xd800);
  class Thing {}
  for (const bad of [{ a: NaN }, { a: Infinity }, { a: undefined }, { a: () => 1 }, { a: 1n }, { a: new Date(0) }, { a: new Thing() }, { a: sparse }, { a: lone }, { [lone]: 1 }, { a: Symbol('s') }]) {
    assert.throws(() => canonicalize(bad), CanonicalError, JSON.stringify(Object.keys(bad)));
  }
  const sym = { a: 1 };
  sym[Symbol('k')] = 2;
  assert.throws(() => canonicalize(sym), /symbol keys/);
  assert.equal(canonicalize(Object.assign(Object.create(null), { b: 1, a: 2 })), '{"a":2,"b":1}');
});

test('depth and size limits hold at the boundary', () => {
  let ok = {};
  for (let i = 0; i < MAX_DEPTH; i++) ok = { a: ok };
  assert.doesNotThrow(() => canonicalize(ok));
  assert.throws(() => canonicalize({ a: ok }), /nesting deeper/);
  const cyclic = {};
  cyclic.self = cyclic;
  assert.throws(() => canonicalize(cyclic), /nesting deeper/);
  assert.doesNotThrow(() => canonicalize({ s: 'x'.repeat(64 * 1024 - 8) }));
  assert.throws(() => canonicalize({ s: 'x'.repeat(64 * 1024) }), /larger than/);
});

test('a __proto__ member from JSON text is data, hashed like any other name', () => {
  const v = JSON.parse('{"__proto__": {"admin": true}, "a": 1}');
  assert.equal(canonicalize(v), '{"__proto__":{"admin":true},"a":1}');
  assert.equal({}.admin, undefined);
});
