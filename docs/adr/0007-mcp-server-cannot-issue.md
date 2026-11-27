# ADR 0007. The onehop MCP server has no tool that issues a pass

## Status
Accepted, 2026-11-27

## Context
Every interface is also reachable over MCP. An issuing tool there would let any agent connected
to it mint its own permission, which defeats the design.

## Decision
`onehop mcp` offers `policy_check`, `inspect_pass` (does not burn), `audit_verify` and
`audit_recent`, all read only, with file paths limited to allowed roots (`ONEHOP_MCP_ROOTS`, the
working directory by default). Issuing stays in the CLI, the HTTP API (behind a client token) and
the gateway.

## Consequences
+ A coding agent can help write and test policies without the power to grant itself anything.
- `policy_check` lets an agent learn the limits of a policy it can read anyway.

## Confirmation
`test/interfaces.test.js` checks the tool list.
