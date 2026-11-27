# ADR 0006. The MCP gateway holds the identity, the pass travels in _meta

## Status
Accepted, 2026-11-27

## Context
Most agents talk to tools over MCP. The agent and the model must never hold a key or a standing
token, and the model must not be able to say which user it acts for.

## Decision
`onehop mcp gateway` is an MCP server toward the agent and an MCP client toward each downstream
tool server, started as a child process on stdio with a scrubbed environment. The user and the
agent chain come from the gateway config. For every `tools/call` the gateway asks the broker for
a pass and puts it into `params._meta["onehop/pass"]` of the downstream request. `_meta` sent by
the agent is dropped. Tool names are `<server>.<tool>`, which is also the pass audience. An
optional `tools_sha256` pin stops the start when a downstream tool list changes.

## Consequences
+ No change to tool input schemas, and the pass never reaches the model.
+ A downstream server that does not verify still gets policy enforcement at the gateway.
- Full protection against a compromised gateway needs the downstream server to verify.
- The gateway in local mode can read the signing key. Run the broker separately (`onehop serve`,
  remote mode) where that matters.

## Confirmation
`test/gateway.test.js`, including the full `onehop mcp gateway` process.
