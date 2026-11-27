// The pass envelope. A compact JWS (RFC 7515) carrying a JWT claim set (RFC 7519), signed with
// EdDSA over Ed25519 (RFC 8037). Both the header and the claim set are closed: the verifier
// rejects a member it does not know and a member that is missing.
//
// This module only builds and parses the envelope. Which key is trusted, which audience is
// expected and whether a pass was used before is decided in src/verify/verifier.js.
import { sign as edSign } from 'node:crypto';

export const ALG = 'EdDSA';
export const TYP = 'onehop+jwt';
export const HEADER_KEYS = ['alg', 'kid', 'typ'];
export const CLAIM_KEYS = ['act', 'args_hash', 'aud', 'decision', 'exp', 'iat', 'iss', 'jti', 'sub'];
export const MAX_TOKEN_CHARS = 8192;

const B64URL_RE = /^[A-Za-z0-9_-]+$/;

export class TokenFormatError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'TokenFormatError';
    this.code = code;
  }
}

const enc = (obj) => Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');

/**
 * Sign a claim set. The caller has already checked the claims; this only fixes the header and
 * the member order, so two passes with the same claims have the same bytes before signing.
 * @param {object} claims
 * @param {{kid: string, privateKey: import('node:crypto').KeyObject}} key
 */
export function signPass(claims, { kid, privateKey }) {
  const header = { alg: ALG, typ: TYP, kid };
  const ordered = {};
  for (const k of CLAIM_KEYS) ordered[k] = claims[k];
  const input = `${enc(header)}.${enc(ordered)}`;
  const sig = edSign(null, Buffer.from(input, 'ascii'), privateKey);
  return `${input}.${sig.toString('base64url')}`;
}

function decodePart(part, what) {
  if (!B64URL_RE.test(part)) throw new TokenFormatError('malformed', `${what} is not base64url`);
  const buf = Buffer.from(part, 'base64url');
  // Reject non canonical base64url (extra bits), so one token has one spelling.
  if (buf.toString('base64url') !== part) throw new TokenFormatError('malformed', `${what} is not canonical base64url`);
  return buf;
}

function parseJsonObject(buf, what) {
  let v;
  try {
    v = JSON.parse(buf.toString('utf8'));
  } catch {
    throw new TokenFormatError('malformed', `${what} is not JSON`);
  }
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new TokenFormatError('malformed', `${what} is not a JSON object`);
  return v;
}

/**
 * Split and decode a compact JWS without trusting anything in it.
 * @returns {{header: object, claims: object, signingInput: Buffer, signature: Buffer}}
 */
export function decodePass(token) {
  if (typeof token !== 'string' || token.length === 0) throw new TokenFormatError('malformed', 'pass is empty');
  if (token.length > MAX_TOKEN_CHARS) throw new TokenFormatError('malformed', 'pass is too long');
  const parts = token.split('.');
  if (parts.length !== 3) throw new TokenFormatError('malformed', 'pass must have three parts');
  const [h, p, s] = parts;
  if (!h || !p) throw new TokenFormatError('malformed', 'pass has an empty part');
  const header = parseJsonObject(decodePart(h, 'header'), 'header');
  const claims = parseJsonObject(decodePart(p, 'payload'), 'payload');
  const signature = s === '' ? Buffer.alloc(0) : decodePart(s, 'signature');
  return { header, claims, signingInput: Buffer.from(`${h}.${p}`, 'ascii'), signature };
}

/** Unsigned helper for tests and the attack suite: re-encode a decoded pass with changes. */
export function reassemble(header, claims, signature) {
  return `${enc(header)}.${enc(claims)}.${Buffer.from(signature).toString('base64url')}`;
}

export const encodeSegment = enc;
