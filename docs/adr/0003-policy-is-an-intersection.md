# ADR 0003. A call needs the user and every agent in the chain to allow it

## Status
Accepted, 2026-11-27

## Context
An agent acts for a user. The agent must never be able to do more than that user, and an agent
that delegates to another agent must not hand over more than it has. Prompt injection can make
any agent ask for anything, so the rules cannot live in the model.

## Decision
The policy is a JSON file with a closed schema. Users get rules directly and through roles; any
one source allowing the call is enough for the user. Each agent has its own allowlist and a
`delegate_to` list. A request is granted only if the user allows it and every agent in the actor
chain allows it, and each delegation step is listed. Rules per tool are `true` or a closed object
of argument constraints (`type`, `required`, `enum`, `const`, `min`, `max`, `maxLength`,
`prefix`, `pathPrefix`). An argument a rule does not name is denied. Deny reasons name the rule
and the limit, never the value.

## Consequences
+ Deny by default everywhere, for an unknown user, agent, tool or argument.
+ The decision is a pure function and is tested column by column against the decision table.
- No rate or budget rules per day in 0.1.0. They need state and are left for a later version.

## Confirmation
`test/policy.test.js`, one test per decision table column, plus constraint boundaries.
