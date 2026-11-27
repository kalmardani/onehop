# Changelog

The format follows Keep a Changelog, and the project uses semantic versioning. Versions below
1.0.0 make no stability promise.

## 0.1.0, 2026-11-27

### Added
- Single hop passes. A compact JWS with EdDSA over Ed25519, header `alg`, `typ` (`onehop+jwt`)
  and `kid`, claims `iss`, `sub`, the nested `act` actor chain, `aud` (one tool), `args_hash`,
  `jti`, `iat`, `exp` (60 s by default, at most 300 s) and `decision`. Closed header and claim
  sets, one fixed algorithm, `crit` rejected.
- Canonical JSON of tool arguments following RFC 8785 for plain JSON, with refusal of anything
  else, and the argument hash.
- Keys with `onehop keys init|rotate|retire|list`, RFC 7638 thumbprints as `kid`, a JWKS file per
  issuer, keys looked up only inside the issuer's own key set.
- Policy file with users, roles and agents, argument constraints (`type`, `required`, `enum`,
  `const`, `min`, `max`, `maxLength`, `prefix`, `pathPrefix`), delegation lists, a closed schema,
  and grants only where the user and every agent in the chain agree. `onehop policy check`.
- Broker with `onehop issue`, a hash chained append only audit log in SQLite for every decision,
  `onehop audit verify|list|head`, fail closed when the log cannot be written.
- Verifier library with a memory or SQLite replay store, MCP helper, HTTP middleware with RFC 9457
  problem details, `onehop verify` and `--inspect`.
- MCP gateway `onehop mcp gateway`, in process or remote broker, pass in `_meta`, tool list pinning.
- Broker HTTP API `onehop serve` with client tokens (`onehop clients`), loopback Host check, Origin
  refusal, rate limit.
- Inspection MCP server `onehop mcp` without any issuing tool.
- Example tool server with fake payments, mail and an inbox that holds a prompt injection.
- Attack suite `onehop attack` with 17 attacks against the example tool server.
- Demo agent loop `onehop demo` with scripted and real models through the gateway.
- Provider layer with openai, anthropic, claude-cli, codex-cli and fake adapters, api-key, OAuth
  (client credentials, authorization code with PKCE, device grant) and subscription auth through
  the official CLIs, `onehop auth login|status|logout`.
- CI on Ubuntu, macOS and Windows with Node 22 and 24, and on Node 22.5.1.
