// Canonical JSON for tool arguments, and the argument hash a pass carries.
//
// The form follows the JSON Canonicalization Scheme (RFC 8785) for I-JSON input.
//   - object members sorted by their names as UTF-16 code unit sequences, no whitespace
//   - strings escaped as ECMAScript JSON.stringify escapes them
//   - numbers in the ECMAScript shortest round trip form, -0 written as 0
//   - literals null, true, false
// Anything that is not plain JSON is refused instead of silently changed. NaN, Infinity,
// undefined, functions, symbols, BigInt, Date and other class instances, sparse arrays, lone
// surrogates in strings or names, nesting deeper than MAX_DEPTH and output larger than
// MAX_BYTES all throw a CanonicalError. A refusal is safe because the broker then denies.
//
// Both sides hash the parsed value. The gateway hashes the arguments object it is about to
// forward, the tool hashes the arguments object it received. Duplicate member names in raw JSON
// text are resolved by the JSON parser before either side sees them, so both sides must use a
// parser with the same rule (last one wins, as JSON.parse does).
import { createHash } from 'node:crypto';

export const MAX_DEPTH = 32;
export const MAX_BYTES = 64 * 1024;

export class CanonicalError extends Error {
  constructor(message) {
    super(message);
    this.name = 'CanonicalError';
  }
}

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function str(s, where) {
  if (LONE_SURROGATE.test(s)) throw new CanonicalError(`${where} contains a lone surrogate`);
  return JSON.stringify(s);
}

function walk(v, depth, path) {
  if (depth > MAX_DEPTH) throw new CanonicalError(`nesting deeper than ${MAX_DEPTH} at ${path}`);
  if (v === null) return 'null';
  switch (typeof v) {
    case 'boolean':
      return v ? 'true' : 'false';
    case 'number':
      if (!Number.isFinite(v)) throw new CanonicalError(`${path} is not a finite number`);
      return JSON.stringify(Object.is(v, -0) ? 0 : v);
    case 'string':
      return str(v, path);
    case 'object': {
      if (Array.isArray(v)) {
        const parts = [];
        for (let i = 0; i < v.length; i++) {
          if (!(i in v)) throw new CanonicalError(`${path}[${i}] is a hole in a sparse array`);
          parts.push(walk(v[i], depth + 1, `${path}[${i}]`));
        }
        return `[${parts.join(',')}]`;
      }
      const proto = Object.getPrototypeOf(v);
      if (proto !== Object.prototype && proto !== null) throw new CanonicalError(`${path} is not a plain object`);
      if (Object.getOwnPropertySymbols(v).length) throw new CanonicalError(`${path} has symbol keys`);
      // Default sort compares UTF-16 code units, which is the order RFC 8785 requires.
      const keys = Object.keys(v).sort();
      const parts = [];
      for (const k of keys) parts.push(`${str(k, `name at ${path}`)}:${walk(v[k], depth + 1, `${path}.${k.slice(0, 40)}`)}`);
      return `{${parts.join(',')}}`;
    }
    default:
      throw new CanonicalError(`${path} has unsupported type ${typeof v}`);
  }
}

/** Canonical JSON text of any JSON value. Throws CanonicalError. */
export function canonicalize(value, { maxBytes = MAX_BYTES } = {}) {
  const out = walk(value, 0, '$');
  if (Buffer.byteLength(out, 'utf8') > maxBytes) throw new CanonicalError(`canonical form is larger than ${maxBytes} bytes`);
  return out;
}

/**
 * The argument hash of a pass. Tool arguments are always a JSON object; a missing arguments
 * field counts as {}. Returns base64url of SHA-256 over the UTF-8 canonical text.
 */
export function argsHash(args) {
  const a = args === undefined ? {} : args;
  if (a === null || typeof a !== 'object' || Array.isArray(a)) throw new CanonicalError('tool arguments must be a JSON object');
  return createHash('sha256').update(canonicalize(a), 'utf8').digest('base64url');
}

/** SHA-256 hex of the canonical form, used for the policy hash and the audit chain. */
export function canonicalSha256Hex(value) {
  return createHash('sha256').update(canonicalize(value, { maxBytes: 8 * 1024 * 1024 }), 'utf8').digest('hex');
}
