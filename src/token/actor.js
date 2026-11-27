// The actor chain. Inside onehop it is an array, first agent first:
//   ['assistant', 'researcher']  means the user started `assistant`, which delegated to
//   `researcher`, and `researcher` is making this call.
// In the pass it is the nested `act` claim in the style of OAuth token exchange (RFC 8693):
// the outermost `act` is the current actor and the most deeply nested one is the first agent.
//   {"sub":"researcher","act":{"sub":"assistant"}}
import { isPrincipal } from '../ids.js';

export const MAX_CHAIN = 8;

export class ActorChainError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ActorChainError';
  }
}

/** Check an array chain. Throws ActorChainError. */
export function checkChain(actors, sub) {
  if (!Array.isArray(actors) || actors.length === 0) throw new ActorChainError('the actor chain is empty');
  if (actors.length > MAX_CHAIN) throw new ActorChainError(`the actor chain is longer than ${MAX_CHAIN}`);
  const seen = new Set();
  for (const a of actors) {
    if (!isPrincipal(a)) throw new ActorChainError('an actor id is malformed');
    if (seen.has(a)) throw new ActorChainError(`actor ${a} appears twice in the chain`);
    if (sub !== undefined && a === sub) throw new ActorChainError('the user cannot appear as an agent in its own chain');
    seen.add(a);
  }
  return actors;
}

/** ['a', 'b', 'c'] to {sub:'c', act:{sub:'b', act:{sub:'a'}}}. */
export function chainToAct(actors) {
  checkChain(actors);
  let act = null;
  for (const a of actors) act = act ? { sub: a, act } : { sub: a };
  return act;
}

/** The inverse of chainToAct, with a closed shape check on every level. */
export function actToChain(act) {
  const out = [];
  let node = act;
  for (let depth = 0; node !== undefined; depth++) {
    if (depth >= MAX_CHAIN) throw new ActorChainError(`the actor chain is longer than ${MAX_CHAIN}`);
    if (!node || typeof node !== 'object' || Array.isArray(node)) throw new ActorChainError('an act level is not an object');
    for (const k of Object.keys(node)) if (k !== 'sub' && k !== 'act') throw new ActorChainError(`unknown member ${k.slice(0, 20)} in act`);
    if (!isPrincipal(node.sub)) throw new ActorChainError('an act level has no valid sub');
    out.push(node.sub);
    node = node.act;
  }
  return out.reverse();
}
