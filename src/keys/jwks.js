// Trusted public keys on the verifying side. Each JWKS file names its issuer, and a key is only
// ever looked up inside the key set of the issuer the pass claims. A key that belongs to a
// different issuer, or one the attacker made, is not found. Keys are files, never fetched from
// a URL found in a token.
import fs from 'node:fs';
import { createPublicKey } from 'node:crypto';
import { isIssuer } from '../ids.js';
import { thumbprint } from './keyring.js';

export class TrustError extends Error {
  constructor(message) {
    super(message);
    this.name = 'TrustError';
  }
}

function addSet(trust, jwks, where) {
  if (!jwks || typeof jwks !== 'object' || !Array.isArray(jwks.keys)) throw new TrustError(`${where} is not a JWKS object with a keys array`);
  if (!isIssuer(jwks.issuer)) throw new TrustError(`${where} has no valid issuer member`);
  const set = trust.get(jwks.issuer) ?? new Map();
  for (const k of jwks.keys) {
    if (k?.kty !== 'OKP' || k?.crv !== 'Ed25519') throw new TrustError(`${where} has a key that is not Ed25519`);
    if (k.alg !== undefined && k.alg !== 'EdDSA') throw new TrustError(`${where} has a key with alg other than EdDSA`);
    if (k.use !== undefined && k.use !== 'sig') throw new TrustError(`${where} has a key not meant for signatures`);
    if (k.d !== undefined) throw new TrustError(`${where} contains a private key. Give tool servers jwks.json, never keys.json`);
    const kid = thumbprint(k);
    if (k.kid !== kid) throw new TrustError(`${where} has a key whose kid is not its thumbprint`);
    let key;
    try {
      key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: k.x }, format: 'jwk' });
    } catch {
      throw new TrustError(`${where} has a key that does not parse`);
    }
    set.set(kid, key);
  }
  trust.set(jwks.issuer, set);
}

/**
 * Build the trust store from JWKS objects or file paths.
 * @param {Array<string|object>} sources
 * @returns {Map<string, Map<string, import('node:crypto').KeyObject>>} issuer to kid to key
 */
export function loadTrust(sources) {
  const list = Array.isArray(sources) ? sources : [sources];
  if (list.length === 0) throw new TrustError('no trusted key set given');
  const trust = new Map();
  for (const src of list) {
    if (typeof src === 'string') {
      let data;
      try {
        data = JSON.parse(fs.readFileSync(src, 'utf8'));
      } catch (err) {
        throw new TrustError(`cannot read JWKS ${src}: ${err.code ?? err.message}`);
      }
      addSet(trust, data, src);
    } else addSet(trust, src, 'JWKS object');
  }
  return trust;
}
