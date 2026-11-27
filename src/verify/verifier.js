// The verifier a tool server calls before it acts. It needs only public keys.
//
// Order of checks (see the verifier decision table in DEVELOPER.md):
//   envelope, algorithm, crit, closed header, closed claim set, issuer, key of that issuer,
//   signature, time, audience, subject, actor chain, argument hash, and last the replay store.
// Nothing in the claims is trusted before the signature check. The replay store is touched
// last, so a pass shown with edited arguments is rejected without burning it for the honest call.
import { timingSafeEqual, verify as edVerify } from 'node:crypto';
import { argsHash } from '../canonical.js';
import { isIssuer, isPrincipal, isToolId } from '../ids.js';
import { loadTrust } from '../keys/jwks.js';
import { actToChain, checkChain, ActorChainError } from '../token/actor.js';
import { ALG, CLAIM_KEYS, HEADER_KEYS, TYP, decodePass, TokenFormatError } from '../token/jwt.js';
import { memoryReplayStore } from './replay.js';

export const VERIFY_CODES = [
  'missing_pass',
  'malformed',
  'alg_not_allowed',
  'crit_unsupported',
  'bad_header',
  'bad_claims',
  'unknown_issuer',
  'unknown_key',
  'bad_signature',
  'not_yet_valid',
  'expired',
  'lifetime_too_long',
  'wrong_audience',
  'wrong_subject',
  'bad_actor_chain',
  'actor_not_allowed',
  'args_mismatch',
  'replayed',
];

export class VerifyError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'VerifyError';
    this.code = code;
  }
}

const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const DECISION_RE = /^dec_[A-Za-z0-9_-]{22}$/;

function sameText(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
}

/**
 * @param {object} opts
 * @param {Map|Array<string|object>|string|object} opts.trust trust store from loadTrust, or JWKS sources
 * @param {string[]} [opts.issuers] accept only these issuers (default every issuer in the trust store)
 * @param {string[]} [opts.algorithms] must be ['EdDSA'], the only algorithm onehop signs with
 * @param {number} [opts.clockSkewSec] 0 to 60, default 5
 * @param {number} [opts.maxLifetimeSec] 1 to 3600, default 300
 * @param {object} [opts.replayStore] default an in memory store
 * @param {string[]} [opts.allowedActors] if set, the current actor must be one of these
 * @param {() => number} [opts.now]
 */
export function createVerifier(opts = {}) {
  const trust = opts.trust instanceof Map ? opts.trust : loadTrust(opts.trust ?? []);
  const algorithms = opts.algorithms ?? [ALG];
  if (algorithms.length !== 1 || algorithms[0] !== ALG) throw new Error('onehop passes are signed with EdDSA only, configure algorithms: ["EdDSA"]');
  const issuers = new Set(opts.issuers ?? [...trust.keys()]);
  for (const i of issuers) if (!isIssuer(i) || !trust.has(i)) throw new Error(`issuer ${String(i).slice(0, 60)} has no key set in the trust store`);
  const skew = opts.clockSkewSec ?? 5;
  if (!Number.isInteger(skew) || skew < 0 || skew > 60) throw new Error('clock skew must be an integer between 0 and 60 seconds');
  const maxLifetime = opts.maxLifetimeSec ?? 300;
  if (!Number.isInteger(maxLifetime) || maxLifetime < 1 || maxLifetime > 3600) throw new Error('max lifetime must be an integer between 1 and 3600 seconds');
  const replay = opts.replayStore ?? memoryReplayStore({ now: opts.now });
  const allowedActors = opts.allowedActors ? new Set(opts.allowedActors) : null;
  const now = opts.now ?? Date.now;

  /**
   * Verify a pass for one call and burn it.
   * @param {string} token
   * @param {{audience: string, args: object|undefined, subject?: string}} expect
   * @returns {{iss: string, sub: string, actors: string[], tool: string, decision: string, jti: string, iat: number, exp: number, kid: string}}
   */
  function verify(token, expect = {}) {
    return check(token, expect, { args: true, consume: true });
  }

  /**
   * Check a pass without burning it, for `onehop verify --inspect` and the MCP inspect tool.
   * Without an audience the pass's own aud is used, without arguments the hash is not compared.
   * The result says which checks ran. Never use this in front of a tool.
   */
  function inspect(token, expect = {}) {
    let audience = expect.audience;
    if (audience === undefined) {
      try {
        audience = decodePass(token).claims.aud;
      } catch {
        audience = 'unknown.unknown';
      }
      if (!isToolId(audience)) audience = 'unknown.unknown';
    }
    const out = check(token, { ...expect, audience }, { args: expect.args !== undefined, consume: false });
    return { ...out, checked: { audience: expect.audience !== undefined, args: expect.args !== undefined, replay: false } };
  }

  function check(token, expect, mode) {
    if (!isToolId(expect.audience)) throw new Error('verify needs the tool id this server is acting as (audience)');
    if (token === undefined || token === null || token === '') throw new VerifyError('missing_pass', 'no pass was presented');

    let decoded;
    try {
      decoded = decodePass(token);
    } catch (err) {
      if (err instanceof TokenFormatError) throw new VerifyError('malformed', err.message);
      throw err;
    }
    const { header, claims, signingInput, signature } = decoded;

    if (header.alg !== ALG) throw new VerifyError('alg_not_allowed', `algorithm ${String(header.alg).slice(0, 20)} is not accepted`);
    if ('crit' in header) throw new VerifyError('crit_unsupported', 'the pass names critical header extensions');
    const hk = Object.keys(header).sort();
    if (hk.length !== HEADER_KEYS.length || hk.some((k, i) => k !== HEADER_KEYS[i])) throw new VerifyError('bad_header', 'header must have exactly alg, kid and typ');
    if (header.typ !== TYP) throw new VerifyError('bad_header', `typ must be ${TYP}`);
    if (typeof header.kid !== 'string' || !B64URL_RE.test(header.kid) || header.kid.length > 64) throw new VerifyError('bad_header', 'kid is malformed');

    const ck = Object.keys(claims).sort();
    const missing = CLAIM_KEYS.filter((k) => !ck.includes(k));
    const extra = ck.filter((k) => !CLAIM_KEYS.includes(k));
    if (missing.length) throw new VerifyError('bad_claims', `missing claims ${missing.join(', ')}`);
    if (extra.length) throw new VerifyError('bad_claims', `unknown claims ${extra.map((k) => k.slice(0, 20)).join(', ')}`);
    if (!isIssuer(claims.iss)) throw new VerifyError('bad_claims', 'iss is malformed');
    if (!isPrincipal(claims.sub)) throw new VerifyError('bad_claims', 'sub is malformed');
    if (!isToolId(claims.aud)) throw new VerifyError('bad_claims', 'aud must be one tool id');
    if (typeof claims.args_hash !== 'string' || claims.args_hash.length !== 43 || !B64URL_RE.test(claims.args_hash)) throw new VerifyError('bad_claims', 'args_hash is malformed');
    if (typeof claims.jti !== 'string' || claims.jti.length < 16 || claims.jti.length > 64 || !B64URL_RE.test(claims.jti)) throw new VerifyError('bad_claims', 'jti is malformed');
    if (!Number.isSafeInteger(claims.iat) || !Number.isSafeInteger(claims.exp)) throw new VerifyError('bad_claims', 'iat and exp must be integers');
    if (typeof claims.decision !== 'string' || !DECISION_RE.test(claims.decision)) throw new VerifyError('bad_claims', 'decision is malformed');

    if (!issuers.has(claims.iss)) throw new VerifyError('unknown_issuer', 'the issuer is not trusted here');
    const key = trust.get(claims.iss)?.get(header.kid);
    if (!key) throw new VerifyError('unknown_key', 'the key is not in the key set of this issuer');

    let good = false;
    try {
      good = signature.length === 64 && edVerify(null, signingInput, key, signature);
    } catch {
      good = false;
    }
    if (!good) throw new VerifyError('bad_signature', 'the signature does not verify');

    const t = Math.floor(now() / 1000);
    if (claims.iat > t + skew) throw new VerifyError('not_yet_valid', 'the pass was issued in the future');
    if (t >= claims.exp + skew) throw new VerifyError('expired', 'the pass has expired');
    const life = claims.exp - claims.iat;
    if (life <= 0 || life > maxLifetime) throw new VerifyError('lifetime_too_long', `the pass lifetime must be between 1 and ${maxLifetime} seconds`);

    if (claims.aud !== expect.audience) throw new VerifyError('wrong_audience', 'the pass is for a different tool');
    if (expect.subject !== undefined && expect.subject !== null && claims.sub !== expect.subject) throw new VerifyError('wrong_subject', 'the pass is for a different user');

    let actors;
    try {
      actors = checkChain(actToChain(claims.act), claims.sub);
    } catch (err) {
      if (err instanceof ActorChainError) throw new VerifyError('bad_actor_chain', err.message);
      throw err;
    }
    if (allowedActors && !allowedActors.has(actors[actors.length - 1])) throw new VerifyError('actor_not_allowed', 'this tool does not accept calls from that agent');

    if (mode.args) {
      let received;
      try {
        received = argsHash(expect.args);
      } catch (err) {
        throw new VerifyError('args_mismatch', `the received arguments cannot be hashed: ${err.message}`);
      }
      if (!sameText(received, claims.args_hash)) throw new VerifyError('args_mismatch', 'the arguments differ from the ones the pass was issued for');
    }

    if (mode.consume && !replay.consume(`${claims.iss}\n${claims.jti}`, (claims.exp + skew) * 1000)) throw new VerifyError('replayed', 'the pass was already used');

    return Object.freeze({
      iss: claims.iss,
      sub: claims.sub,
      actors: Object.freeze(actors),
      tool: claims.aud,
      decision: claims.decision,
      jti: claims.jti,
      iat: claims.iat,
      exp: claims.exp,
      kid: header.kid,
    });
  }

  return { verify, inspect, replayStore: replay, issuers: [...issuers] };
}
