# ADR 0005. Fixed check order in the verifier, the replay store last

## Status
Accepted, 2026-11-27

## Context
A captured pass could be shown first with edited arguments. If that attempt burned the pass id,
an attacker could block the honest call (a cheap denial of service). Claims must not be trusted
before the signature is checked.

## Decision
The verifier checks the envelope, the algorithm, `crit`, the closed header and claim sets, the
issuer, the key of that issuer, the signature, time with a small skew (5 s default), the lifetime
cap, audience, subject, actor chain, the argument hash, and only then consumes the `jti`. The
replay store keeps an id until expiry plus skew. A memory store is the default, a SQLite store
serves several processes.

## Consequences
+ A rejected attempt never burns the honest pass.
+ Each rejection has one stable code, used by the attack suite and by tool servers in logs.
- Two processes that verify the same tool must share the SQLite replay store, or a pass could be
  used once per process.

## Confirmation
`test/verify.test.js`, "a pass shown with edited arguments is not burned".
