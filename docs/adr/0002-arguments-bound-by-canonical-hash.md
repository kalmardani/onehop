# ADR 0002. Arguments are bound by a hash of their canonical JSON

## Status
Accepted, 2026-11-27

## Context
A pass for "pay 120 EUR to Bob" must not work for "pay 4900 EUR to Bob". The gateway and the tool
see the same arguments as parsed JSON, but key order, whitespace and number spelling can differ
between serialisers.

## Decision
The pass carries `args_hash`, base64url SHA-256 over the canonical JSON of the arguments object.
The canonical form follows RFC 8785 for I-JSON input (UTF-16 ordered member names, ECMAScript
number form, no whitespace). Input that is not plain JSON (NaN, Infinity, BigInt, class instances,
sparse arrays, lone surrogates, depth above 32, more than 64 KB) is refused, which makes the
broker deny. A missing `arguments` member counts as `{}`. The arguments themselves are not stored
in the pass or the audit log.

## Consequences
+ Any change of a value, an added member or a changed type breaks the match.
+ The hash can be recomputed by any RFC 8785 implementation.
- Both sides must parse JSON text with the same duplicate key rule (last wins). A tool that uses
  a different parser could see different values. This is written in the README limits.
- Large integers above 2^53 lose precision in JSON parsers; amounts should be integers in minor
  units.

## Confirmation
`test/canonical.test.js` checks the RFC 8785 sample and its ordering example byte for byte.
