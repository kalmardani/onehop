# ADR 0001. The pass is a JWT with one fixed algorithm and closed member sets

## Status
Accepted, 2026-11-27

## Context
Tool servers must verify a pass with a public key only, in any language, without calling the
broker. JWT verification has a long list of known failures: `alg none`, algorithm confusion
(an HMAC keyed with the public key), `kid` and `jku` tricks, a token for one service accepted by
another, and extensions the verifier silently ignores.

## Decision
A pass is a compact JWS with EdDSA over Ed25519. The verifier accepts exactly one algorithm,
`EdDSA`, configured, never read from the token. The header must be exactly `alg`, `kid` and `typ`,
with `typ` set to `onehop+jwt`; any `crit` member is rejected. The claim set is closed and
complete: `iss`, `sub`, `act`, `aud`, `args_hash`, `jti`, `iat`, `exp`, `decision`, nothing more,
nothing less. The `kid` is the RFC 7638 thumbprint of the key and is looked up only inside the key
set of the issuer the pass names. Key sets come from files, never from a URL inside a token.

## Consequences
+ Every known JWT confusion attack fails at a fixed, tested step.
+ Any language with Ed25519 and JSON can verify a pass.
- Adding a claim later is a breaking change for old verifiers. That is intended.
- No other algorithm is supported, so a deployment that needs ES256 needs a new version.

## Confirmation
`test/verify.test.js` covers each header and claim rule. The attack suite runs `alg none`,
algorithm confusion, a forged signature, an unknown key and a key from the wrong issuer.
