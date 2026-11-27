// The broker decides and issues. For one request it canonicalises the arguments, evaluates the
// policy, writes the decision to the audit log, and only on a grant signs a pass. If the audit
// write fails no pass is issued (fail closed).
import { argsHash, CanonicalError } from '../canonical.js';
import { evaluate } from '../policy/evaluate.js';
import { chainToAct, checkChain, ActorChainError } from '../token/actor.js';
import { signPass } from '../token/jwt.js';
import { randomId } from '../ids.js';

export const DEFAULT_TTL_SEC = 60;
export const MAX_TTL_SEC = 300;

export class BrokerError extends Error {
  constructor(message) {
    super(message);
    this.name = 'BrokerError';
  }
}

const printable = (v, n = 128) => (typeof v === 'string' ? v : JSON.stringify(v) ?? String(v)).replace(/[\u0000-\u001f\u007f]/g, '?').slice(0, n);

export function checkTtl(ttl) {
  const t = ttl ?? DEFAULT_TTL_SEC;
  if (!Number.isInteger(t) || t < 1 || t > MAX_TTL_SEC) throw new BrokerError(`pass lifetime must be an integer between 1 and ${MAX_TTL_SEC} seconds`);
  return t;
}

/**
 * @param {{policy: object, signer: {issuer: string, kid: string, privateKey: object}, audit: {append: Function}, ttlSec?: number, now?: () => number}} opts
 */
export function createBroker({ policy, signer, audit, ttlSec, now = Date.now }) {
  if (!policy?.hash) throw new BrokerError('the broker needs a validated policy');
  if (!signer?.privateKey) throw new BrokerError('the broker needs a signing key');
  if (!audit?.append) throw new BrokerError('the broker needs an audit log');
  const defaultTtl = checkTtl(ttlSec);

  /**
   * @param {{sub: string, actors: string[], tool: string, args?: object, ttlSec?: number}} req
   * @returns {{granted: boolean, decision: string, code: string, detail: string, pass?: string, exp?: number, jti?: string}}
   */
  function issue(req) {
    const ttl = req.ttlSec === undefined ? defaultTtl : checkTtl(req.ttlSec);
    const t = Math.floor(now() / 1000);
    const decision = randomId('dec_');
    const actors = Array.isArray(req.actors) ? req.actors.map((a) => printable(a, 128)) : [];
    const base = {
      id: decision,
      at: new Date(t * 1000).toISOString(),
      sub: printable(req.sub),
      actors,
      tool: printable(req.tool, 180),
      policy_hash: policy.hash,
    };

    let hash;
    let result;
    try {
      hash = argsHash(req.args);
    } catch (err) {
      if (!(err instanceof CanonicalError)) throw err;
      result = { outcome: 'deny', code: 'bad_args', detail: err.message.slice(0, 200) };
    }
    if (!result) {
      try {
        checkChain(req.actors, req.sub);
        result = evaluate(policy, { sub: req.sub, actors: req.actors, tool: req.tool, args: req.args ?? {} });
      } catch (err) {
        if (!(err instanceof ActorChainError)) throw err;
        result = { outcome: 'deny', code: 'unknown_agent', detail: err.message };
      }
    }

    if (result.outcome !== 'grant') {
      audit.append({ ...base, outcome: 'deny', code: result.code, detail: result.detail, args_hash: hash ?? 'invalid' });
      return { granted: false, decision, code: result.code, detail: result.detail };
    }

    const jti = randomId();
    const exp = t + ttl;
    audit.append({ ...base, outcome: 'grant', code: result.code, detail: result.detail, args_hash: hash, jti, exp, kid: signer.kid });
    const pass = signPass(
      { iss: signer.issuer, sub: req.sub, act: chainToAct(req.actors), aud: req.tool, args_hash: hash, jti, iat: t, exp, decision },
      signer,
    );
    return { granted: true, decision, code: result.code, detail: result.detail, pass, exp, jti };
  }

  return { issue, issuer: signer.issuer, kid: signer.kid, policyHash: policy.hash };
}
