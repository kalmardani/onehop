// Signing keys of one issuer. Ed25519 through node:crypto, stored as JWK.
//
//   <dir>/keys.json   private, mode 0600 where the OS has POSIX modes. Issuer id, active kid,
//                     every key with its status: active, previous or retired.
//   <dir>/jwks.json   public. Issuer id and the public keys of the active and previous keys.
//                     This is the only file a tool server needs.
//
// Rotation makes a new active key and keeps the old one as previous, so passes signed a moment
// before the rotation still verify until they expire. The key before that becomes retired and
// leaves the JWKS. A pass lives 60 seconds by default, so one previous key is enough.
import fs from 'node:fs';
import path from 'node:path';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes } from 'node:crypto';
import { isIssuer } from '../ids.js';

export class KeyError extends Error {
  constructor(message) {
    super(message);
    this.name = 'KeyError';
  }
}

/** RFC 7638 thumbprint of an Ed25519 public JWK, used as the kid. */
export function thumbprint(jwk) {
  if (jwk?.kty !== 'OKP' || jwk?.crv !== 'Ed25519' || typeof jwk?.x !== 'string') throw new KeyError('not an Ed25519 public JWK');
  const canonical = `{"crv":"Ed25519","kty":"OKP","x":"${jwk.x}"}`;
  return createHash('sha256').update(canonical, 'utf8').digest('base64url');
}

export function newKey(now = Date.now()) {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const pub = publicKey.export({ format: 'jwk' });
  const priv = privateKey.export({ format: 'jwk' });
  const kid = thumbprint(pub);
  return { kid, created: new Date(now).toISOString(), status: 'active', public: { kty: 'OKP', crv: 'Ed25519', x: pub.x }, private: { kty: 'OKP', crv: 'Ed25519', x: priv.x, d: priv.d } };
}

export function writeFileAtomic(file, text, mode) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = path.join(path.dirname(file), `.${path.basename(file)}.${randomBytes(4).toString('hex')}.tmp`);
  fs.writeFileSync(tmp, text, { mode });
  try {
    fs.chmodSync(tmp, mode);
  } catch {
    // No POSIX modes on this file system.
  }
  fs.renameSync(tmp, file);
}

const keysFile = (dir) => path.join(dir, 'keys.json');
export const jwksFile = (dir) => path.join(dir, 'jwks.json');

function readState(dir) {
  const file = keysFile(dir);
  let state;
  try {
    state = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (err) {
    if (err.code === 'ENOENT') throw new KeyError(`no key directory at ${dir}. Run "onehop keys init --dir ${dir} --issuer <id>"`);
    throw new KeyError(`cannot read ${file}: ${err.message}`);
  }
  if (!state || state.version !== 1 || !isIssuer(state.issuer) || !Array.isArray(state.keys)) throw new KeyError(`${file} is not a onehop key file`);
  const active = state.keys.filter((k) => k.status === 'active');
  if (active.length !== 1) throw new KeyError(`${file} must have exactly one active key`);
  for (const k of state.keys) {
    if (thumbprint(k.public) !== k.kid) throw new KeyError(`${file} has a key whose kid does not match its public key`);
    if (!['active', 'previous', 'retired'].includes(k.status)) throw new KeyError(`${file} has a key with an unknown status`);
  }
  return state;
}

function writeState(dir, state) {
  writeFileAtomic(keysFile(dir), `${JSON.stringify(state, null, 2)}\n`, 0o600);
  writeFileAtomic(jwksFile(dir), `${JSON.stringify(publicJwks(state), null, 2)}\n`, 0o644);
}

/** The public key set of an issuer, as tool servers load it. */
export function publicJwks(state) {
  return {
    issuer: state.issuer,
    keys: state.keys
      .filter((k) => k.status === 'active' || k.status === 'previous')
      .map((k) => ({ kty: 'OKP', crv: 'Ed25519', x: k.public.x, kid: k.kid, alg: 'EdDSA', use: 'sig' })),
  };
}

export function initKeys(dir, issuer, { now = Date.now() } = {}) {
  if (!isIssuer(issuer)) throw new KeyError('issuer id must be 1 to 200 characters of letters, digits and . _ : / @ + -');
  if (fs.existsSync(keysFile(dir))) throw new KeyError(`${keysFile(dir)} already exists. Use "onehop keys rotate"`);
  const state = { version: 1, issuer, keys: [newKey(now)] };
  writeState(dir, state);
  return summary(state);
}

export function rotateKeys(dir, { now = Date.now() } = {}) {
  const state = readState(dir);
  for (const k of state.keys) {
    if (k.status === 'previous') {
      k.status = 'retired';
      k.retired = new Date(now).toISOString();
    }
    if (k.status === 'active') k.status = 'previous';
  }
  state.keys.push(newKey(now));
  writeState(dir, state);
  return summary(state);
}

/** Retire one previous key early, for example after a suspected leak of an old key. */
export function retireKey(dir, kid, { now = Date.now() } = {}) {
  const state = readState(dir);
  const k = state.keys.find((x) => x.kid === kid);
  if (!k) throw new KeyError(`no key with kid ${String(kid).slice(0, 60)}`);
  if (k.status === 'active') throw new KeyError('the active key cannot be retired, rotate first');
  if (k.status !== 'retired') {
    k.status = 'retired';
    k.retired = new Date(now).toISOString();
  }
  writeState(dir, state);
  return summary(state);
}

function summary(state) {
  return {
    issuer: state.issuer,
    keys: state.keys.map((k) => ({ kid: k.kid, status: k.status, created: k.created, retired: k.retired ?? null })),
  };
}

export function listKeys(dir) {
  return summary(readState(dir));
}

/**
 * Load the signing side. Returns the issuer, the active kid and the private KeyObject. The
 * private key is a KeyObject, which never serialises to JSON, so it cannot end up in a log line
 * by accident.
 */
export function loadSigner(dir) {
  const state = readState(dir);
  const active = state.keys.find((k) => k.status === 'active');
  let privateKey;
  try {
    privateKey = createPrivateKey({ key: active.private, format: 'jwk' });
    // The private half must belong to the public half.
    const pub = createPublicKey(privateKey).export({ format: 'jwk' });
    if (pub.x !== active.public.x) throw new Error('mismatch');
  } catch {
    throw new KeyError(`the active key in ${keysFile(dir)} is damaged`);
  }
  return { issuer: state.issuer, kid: active.kid, privateKey, jwks: publicJwks(state) };
}
