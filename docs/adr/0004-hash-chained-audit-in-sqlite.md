# ADR 0004. Every decision goes to a hash chained SQLite log before a pass exists

## Status
Accepted, 2026-11-27

## Context
After a payment someone will ask who allowed it. The answer must exist for denies too, and an
edited record must be detectable.

## Decision
The broker appends one row per decision to `node:sqlite` inside an immediate transaction, before
it signs anything; if the append fails no pass is issued. Each row carries the user, the actor
chain, the tool, the argument hash, the pass id and expiry, the policy hash and the outcome.
`row_hash = SHA-256(prev_hash, canonical row)`. Triggers refuse UPDATE and DELETE.
`onehop audit verify` recomputes the chain; `--expect-head` compares with a head kept elsewhere.

## Consequences
+ Edits, deletes in the middle and reordering are found and the row is named.
- Removing rows from the end is only found with an external head. The owner decides where heads
  are kept (for example a daily copy into a separate system).
- One writer per file. Enough for the measured rate (see DEVELOPER.md), not for a cluster.

## Confirmation
`test/audit.test.js` edits, re-hashes, deletes, swaps and truncates rows.
