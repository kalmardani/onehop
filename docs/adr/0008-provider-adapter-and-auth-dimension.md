# ADR 0008. Provider adapter and auth as two dimensions in one module

## Status
Accepted, 2026-11-27

## Context
Only the demo agent calls a model. Users connect with an API key, through an OAuth protected
gateway, or with their own subscription of a vendor, which may only be used through the vendor's
official CLI.

## Decision
`src/model/provider.js` resolves an adapter (`openai`, `anthropic`, `claude-cli`, `codex-cli`,
`fake`) and an auth kind (`api-key`, `oauth`, `subscription`, `none`). HTTP adapters take
`api-key` or `oauth`; CLI adapters take only `subscription` and run the official CLI as a
subprocess from a fresh empty temp folder, with no tools and no MCP servers. onehop never reads,
copies or forwards the credentials those CLIs store. On Windows, npm `.cmd` shims are resolved
with PATHEXT and run through cmd.exe with strict quoting; a timeout ends the whole process tree.

## Consequences
+ The demo sees only `complete({system, user})`.
- The CLI adapters carry the vendor CLI's own context per call, which makes them several times
  more expensive in tokens than a direct API call (measured in DEVELOPER.md).

## Confirmation
`test/providers.test.js`, `test/workdir.test.js`, `test/proc.test.js`, `test/oauth.test.js`.
