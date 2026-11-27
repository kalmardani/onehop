# onehop developer notes

This file holds the paper phase (written before the code), the architecture, the module map,
how to test, what was verified and what was not.

## Risk level

Level 2 (production tool for external users). onehop decides which tool calls an AI agent may
make on behalf of a person, signs the permission, and the tool server that moves money or sends
mail trusts that signature. A mistake here turns into a payment or a message the user never
allowed. The full canon workflow applies, including the threat model and the complete
checklist. Level 3 does not apply to onehop itself because it stores no special category data
and has no tenants of its own. It is the control a level 3 system would put in front of its
irreversible tools, so the design follows the level 3 habits where they are cheap (ADRs, a
decision table, an attack suite that runs in CI).

## Paper phase

### One paragraph

onehop is a credential layer for AI agents. The agent never holds a standing secret. For every
single tool call it asks a broker for a pass. The broker reads a JSON policy, checks that the
user the agent works for may make this call with these exact arguments, that the agent itself
(and every agent in a delegation chain) may make it too, writes the decision, granted or denied,
to a hash chained audit log, and only then signs a short lived JWT with Ed25519. The pass names
one tool, carries a hash of the canonical arguments, the user, the full actor chain, a unique id
and an expiry of 60 seconds by default. The tool server verifies the pass with the public key
only, compares the argument hash with the arguments it actually received, and burns the pass id
in a replay store before it acts. The main integration path is an MCP gateway that sits between
the agent and its MCP tool servers, obtains a pass for every `tools/call` and attaches it, so
neither the model nor the agent code ever sees a key.

### IPO sheet

| Input | Source | Trust |
|---|---|---|
| Tool call request (tool name, arguments) | the agent, through the gateway or the HTTP API | untrusted (model output, may follow injected text) |
| User and agent identity | gateway config, or the broker client token on the HTTP API | trusted, never taken from the request body |
| Policy file | the operator | trusted, validated against a closed schema |
| Signing keys | key directory written by `onehop keys` | secret |
| Public key set (JWKS file) | exported by the broker | public, integrity matters |
| Pass presented to a tool | whoever calls the tool | untrusted until verified |
| Tool output (for example an inbox) | downstream tool server | untrusted, may contain injected instructions |
| Model answer (demo only) | provider adapter | untrusted |

| Process | Deterministic? |
|---|---|
| Canonical JSON and argument hash | yes |
| Policy evaluation (user, roles, agents, delegation, argument constraints) | yes |
| Audit append with hash chain | yes |
| Pass signing and verification | yes |
| Replay check | yes |
| Planning the next tool call (demo) | no (model), output schema checked |

| Output | Side effect |
|---|---|
| Signed pass, or a deny with a reason | one audit row per decision, always |
| Verification result with claims, or a rejection code | one replay store entry per accepted pass |
| Tool result forwarded to the agent | the downstream tool acts only after verification |
| `onehop attack` table | exit code 1 if any attack gets through |
| Key directory, JWKS file | files with mode 0600 where the OS supports it |

### Context diagram with trust boundaries

```
  untrusted                 |   trusted (operator side)                   |  tool side
                            |                                             |
 +---------+  MCP stdio     |  +-------------------+    in process or     |  +---------------------+
 |  agent  |---(1)--------->|  |  onehop gateway   |---(2) HTTP loopback->|  |                     |
 | (model) |<--tool result--|  |  user, agents     |    +------------+    |  |                     |
 +---------+                |  |  from config      |--->|   broker   |    |  |                     |
      ^                     |  +-------------------+    | policy     |    |  |                     |
      |                     |       |  (3) MCP stdio,   | keys (sk)  |    |  |  downstream tool    |
      | (7) tool output     |       |  pass in _meta    | audit db   |    |  |  server (payments,  |
      |  may carry          |       +---------------------------------------->  mail) with the     |
      |  injected text      |                           +------------+    |  |  onehop verifier    |
      |                     |                             |   (4) keys    |  |  JWKS (pk only)     |
 +---------+                |                             v   on disk     |  |  replay store       |
 |  model  |<--(6) demo-----|                       [key dir 0600]        |  +---------------------+
 |provider |   prompts      |                       [audit.sqlite] (5)    |         |
 +---------+                |                                             |         v
                            |                                             |   real side effect
```

Numbered flows cross a trust boundary and go into the STRIDE table.

1. Agent to gateway. Tool name and arguments come from the model. The gateway never lets them
   choose the user or the agent identity.
2. Gateway to broker. In process by default. Over HTTP the caller authenticates with a client
   token whose hash maps to one user and one agent chain.
3. Gateway to downstream tool server. The pass travels in `params._meta["onehop/pass"]`, the
   arguments travel unchanged, the tool hashes what it received.
4. Key directory. The private key is the root of trust. Tool servers only get the JWKS file.
5. Audit database. Append only by convention and by trigger, tamper evident by hash chain.
6. Model provider, demo only. Prompts out, untrusted plans back.
7. Tool output back to the model. May contain instructions. It cannot change policy because the
   policy is not in the model's context and not reachable by any tool.

### Data model

Pass (JWT, compact JWS, closed sets on both parts).

| Part | Field | Type and rule |
|---|---|---|
| header | `alg` | exactly `EdDSA`, the only accepted algorithm |
| header | `typ` | exactly `onehop+jwt` (explicit typing, a pass cannot be confused with another JWT) |
| header | `kid` | RFC 7638 thumbprint of the signing key, looked up only inside the issuer's key set |
| header | anything else, `crit` included | rejected |
| claim | `iss` | issuer id, must be in the verifier's trusted issuers |
| claim | `sub` | the user the agent acts for |
| claim | `act` | nested actor chain in the token exchange style, outermost is the current actor, deepest is the first agent the user started |
| claim | `aud` | exactly one tool id, `<server>.<tool>` |
| claim | `args_hash` | base64url SHA-256 of the canonical JSON of the arguments object |
| claim | `jti` | 128 bit random, base64url |
| claim | `iat`, `exp` | integer seconds, `exp - iat` between 1 and 300, default 60 |
| claim | `decision` | id of the audit row that granted the pass |
| claim | anything else | rejected, a missing one too |

Policy file (JSON, closed schema, unknown keys are an error).

```
policy   { version: 1, roles?: {role: Grants}, users: {user: {roles?: [role], tools?: ToolRules}},
           agents: {agent: {tools: ToolRules, delegate_to?: [agent]}} }
ToolRules { "<server>.<tool>": true | { "<arg>": Constraint } }
Constraint { type?, required?, enum?, const?, min?, max?, maxLength?, prefix?, pathPrefix? }
```

`true` allows any arguments. An object is a closed list, an argument it does not name is denied.

Audit row (SQLite table `decisions`).

| Column | Rule |
|---|---|
| `seq` | integer primary key, 1, 2, 3 without gaps |
| `id` | decision id `dec_` plus random, unique |
| `at` | ISO 8601 UTC |
| `outcome` | `grant` or `deny` (CHECK) |
| `reason` | short machine reason plus text, no argument values |
| `sub`, `actors` | user and the actor chain as a JSON array, first agent first |
| `tool`, `args_hash` | the requested tool and the argument hash, never the arguments |
| `jti`, `exp`, `kid` | set on grant, NULL on deny |
| `policy_hash` | SHA-256 of the canonical policy, so a decision can be tied to the rules in force |
| `prev_hash`, `row_hash` | `row_hash = SHA-256(prev_hash, canonical row)`, the first row links to 64 zeros |

Triggers abort UPDATE and DELETE on `decisions`. Who reads and writes. The broker appends,
`onehop audit` reads. Nobody else needs access. Arguments are not stored because they can hold
personal data (recipient addresses, amounts). The hash is enough to match a row to a call.

Replay store. `jti` primary key with its `exp`. Memory map by default, SQLite file when several
processes verify for the same tool. Entries are pruned after `exp` plus skew.

Key directory. `keys.json` (mode 0600) holds the issuer id, the active `kid` and every key
with its private JWK and status (`active`, `previous`, `retired`). `jwks.json` holds the public
keys of active and previous keys plus the issuer id, and is what tool servers load.

Broker clients (HTTP API only). `clients.json` holds the SHA-256 of each client token with the
user and agent chain it stands for. The token is shown once at creation, prefix `ohc_`.

### Quality attribute scenarios

1. Security, forged or reused pass. Source, an attacker who controls the agent, the network
   between gateway and tool, or another user's session. Stimulus, any of the twelve attacks in
   the brief plus three more (no pass, wrong issuer key, delegation outside policy). Environment,
   normal operation. Response, the tool does not act, the rejection carries a code. Measure,
   `onehop attack` rejects all of them and the honest call succeeds, on every CI run, 100 percent.
2. Integrity of the record. Source, someone with write access to the audit file. Stimulus, edits,
   deletes or reorders a row. Response, `onehop audit verify` names the first broken row and exits
   non zero. Measure, tests edit, delete and swap rows and every case is detected. Truncation of
   the tail is detected only against a head hash kept elsewhere (`--expect-head`).
3. Latency. Source, an agent making a tool call through the gateway. Stimulus, one call.
   Response, the pass is issued and verified. Measure, under 10 ms added per call on a laptop,
   dominated by the audit fsync, measured by the gateway test with a timer.

### Decisions likely to change, and the module that hides each

| Decision | Module |
|---|---|
| Token format (JWT today, could be a different envelope) | `src/token/jwt.js` |
| Signing algorithm and key format (Ed25519 JWK) | `src/keys/keyring.js`, `src/keys/jwks.js` |
| Canonical form of arguments | `src/canonical.js` |
| Policy language and its constraints | `src/policy/schema.js`, `src/policy/evaluate.js` |
| Audit storage (SQLite file) | `src/audit/log.js` |
| Replay store (memory or SQLite) | `src/verify/replay.js` |
| Where the pass travels (`_meta` key, HTTP header) | `src/verify/mcp.js`, `src/verify/middleware.js` |
| Broker transport (in process or HTTP) | `src/broker/remote.js`, `src/broker/http.js` |
| Model provider and auth (demo) | `src/model/provider.js`, `src/auth/` |
| MCP protocol version | `src/mcp/jsonrpc.js` |

### Back of the envelope

Computed with a short `node -e` script, not by hand. Inputs are assumptions written next to the
numbers. The measured values replace them in the Verified section once the code exists.

| Quantity | Assumption | Result |
|---|---|---|
| Pass size | header about 60 JSON chars, payload about 380, signature 64 bytes, base64url | about 675 chars, fits any header limit |
| Audit growth | 600 bytes per row, 10 000 decisions a day | 6 MB a day, 2.2 GB a year, so retention needs a decision by the owner |
| Replay store | 100 verified calls a second, 60 s lifetime plus 5 s skew, 120 bytes per entry | 6500 entries, about 780 KB in memory |
| Broker throughput | one SQLite writer, about 2 ms per fsync'd append | about 500 decisions a second, far above one agent's call rate |
| Signing cost | Ed25519 sign and verify are tens of microseconds | negligible next to the fsync |
| Demo LLM tokens | 4 model calls, system 700, tools 350, task 60, history grows 250 a step, 120 out a step | 5940 input and 480 output tokens per run |
| Demo LLM cost | illustrative rate of 3 USD per million input and 15 per million output, to be replaced by the CLI reported cost | about 0.025 USD per run |

Nothing in these numbers calls for a distributed design. One process, one SQLite file.

### Five minute threat model

What are we working on. A broker that signs single use passes, a verifier that tool servers
call, and a gateway between an agent and its tools. The boundaries are the numbered flows above.

| Flow | STRIDE | Threat | Control |
|---|---|---|---|
| 1 | S | the model claims to act for another user | user and agents come from gateway config, the request body has no identity field |
| 1 | E | injected text makes the agent ask for a bigger payment | the policy decides, both the user's and the agent's rule must allow it, intersection |
| 1 | D | the model loops on tool calls | demo step limit, broker rate limit per client on the HTTP API |
| 2 | S | a stolen broker client token | loopback by default, Host header check against DNS rebinding, token stored as a hash, rate limit, and the token still only reaches what the policy allows |
| 2 | T | the request is changed in transit | loopback only by default, TLS is the operator's job on any other interface |
| 3 | T | arguments are edited after the pass was issued | `args_hash` compared with the received arguments |
| 3 | S | a pass for one tool is used on another, or for another user | `aud` must equal the tool, `sub` must equal the session user when the tool knows it |
| 3 | R | nobody can say who allowed a payment | every decision, grant or deny, is an audit row with user and actor chain, the pass carries the decision id |
| 3 | E | `alg none`, HS256 with the public key, unknown `crit`, extra claims | one fixed algorithm, closed header and claim sets |
| 3 | T | replay of a captured pass | `jti` burned on first use, short `exp`, replay check runs last so a rejected attempt does not burn the honest pass |
| 4 | I | the private key leaks | file mode 0600, tool servers get only the JWKS, rotation with `kid`, the key never enters the model context or a downstream env |
| 4 | S | a key from another issuer or a self made key | keys are looked up only inside the claimed issuer's key set |
| 5 | T | audit rows edited or deleted | hash chain, triggers, `audit verify`, external head for the tail |
| 6 | T | the model returns a malformed or hostile plan | closed JSON schema, one repair round, fail closed |
| 7 | E | an email tells the agent to pay an attacker | policy lives outside the model, the demo shows the deny |

What we are not doing now. No network JWKS fetching (files only), no pass revocation list (the
60 second lifetime and single use stand in for it), no TLS in the HTTP API, no multi writer
audit. Tail truncation of the audit log is only detected against an external head.

### Decision table, broker grant

Conditions are evaluated in this order, the first failing one gives the deny reason.

| Condition | R1 | R2 | R3 | R4 | R5 | R6 | R7 | R8 |
|---|---|---|---|---|---|---|---|---|
| C1 arguments are a JSON object that canonicalises within limits | N | Y | Y | Y | Y | Y | Y | Y |
| C2 user is in the policy | . | N | Y | Y | Y | Y | Y | Y |
| C3 every agent in the chain is in the policy | . | . | N | Y | Y | Y | Y | Y |
| C4 each agent may delegate to the next one | . | . | . | N | Y | Y | Y | Y |
| C5 tool id is well formed | . | . | . | . | N | Y | Y | Y |
| C6 user rules (direct or any role) allow tool and arguments | . | . | . | . | . | N | Y | Y |
| C7 every agent's rules allow tool and arguments | . | . | . | . | . | . | N | Y |
| Outcome | deny `bad_args` | deny `unknown_user` | deny `unknown_agent` | deny `delegation_denied` | deny `bad_tool` | deny `user_policy` | deny `agent_policy` | grant |

### Decision table, verifier

| Check, in order | Fails with |
|---|---|
| a pass is present | `missing_pass` |
| three base64url parts, size cap | `malformed` |
| `alg` equals the configured algorithm | `alg_not_allowed` |
| `crit` present | `crit_unsupported` |
| header is exactly `alg`, `kid`, `typ`, and `typ` is right | `bad_header` |
| claim set closed and complete, types | `bad_claims` |
| `iss` trusted | `unknown_issuer` |
| `kid` in that issuer's set | `unknown_key` |
| signature | `bad_signature` |
| `iat` not in the future beyond skew | `not_yet_valid` |
| `exp` plus skew not passed | `expired` |
| lifetime at most the cap | `lifetime_too_long` |
| `aud` equals the tool | `wrong_audience` |
| `sub` equals the session user, when given | `wrong_subject` |
| actor chain well formed, no repeats, depth cap | `bad_actor_chain` |
| current actor allowed by the tool, when configured | `actor_not_allowed` |
| argument hash | `args_mismatch` |
| `jti` not seen before | `replayed` |

The signature is checked before any claim is trusted. The replay store is touched last, after
every other check passed, so a pass presented with edited arguments is rejected without burning
it. (During coding the algorithm and `crit` checks moved in front of the closed header check, so
that `alg none` and an unknown `crit` get their own codes instead of `bad_header`.)

## Architecture

One ESM package, zero runtime and zero dev dependencies, Node 22.5 or newer. A small core (canonical
JSON, the token, keys, the policy, the audit log) and thin interfaces around it.

```
              CLI (bin/onehop.js, src/cli.js)        HTTP API (src/broker/http.js)
                         \                              /
  MCP gateway ---------- broker (src/broker/broker.js) ----- audit log (SQLite)
  (src/mcp/gateway.js)     |  policy/evaluate   token/jwt   keys/keyring
        |                  |
        | MCP stdio, pass in _meta
        v
  tool server ---- verifier (src/verify/verifier.js) ---- replay store, keys/jwks (public only)
  (examples/tool-server.js, or yours via src/index.js, MCP or HTTP middleware)

  demo agent (src/demo) ---- provider layer (src/model, src/auth) ---- vendor CLI or HTTP API
```

The broker side and the verifier side share no state at runtime. The only thing that crosses is
the public key set file.

## Module map

```
bin/onehop.js                 entry, re-runs itself with --experimental-sqlite on Node 22.5 to 22.12
src/cli.js                    every command, exit codes 0 ok, 1 error, 2 usage, 3 denied or rejected
src/index.js                  library exports for tool servers and embedders
src/ids.js                    id patterns for users, agents, servers, tools, issuers, random ids
src/canonical.js              canonical JSON (RFC 8785 for I-JSON), argsHash
src/token/jwt.js              compact JWS sign and decode, closed header and claim lists
src/token/actor.js            actor chain array and nested act claim, chain rules
src/keys/keyring.js           Ed25519 keys, kid thumbprint, init, rotate, retire, jwks.json
src/keys/jwks.js              trust store, issuer bound key sets from files
src/policy/schema.js          closed policy schema, policy hash
src/policy/evaluate.js        decision table, constraints, intersection
src/broker/broker.js          decide, audit, sign, fail closed
src/broker/clients.js         client tokens for the HTTP API, stored as SHA-256
src/broker/http.js            HTTP API, loopback Host check, Origin refused, rate limit
src/broker/remote.js          pass sources for the gateway, local and remote
src/audit/log.js              hash chained append only log, verify, head, list
src/sqlite.js                 lazy node:sqlite loader
src/verify/verifier.js        verify and inspect, the verifier decision table
src/verify/replay.js          memory and SQLite replay stores
src/verify/mcp.js             pass in params._meta["onehop/pass"]
src/verify/middleware.js      HTTP middleware, Onehop-Pass header, RFC 9457 problem details
src/mcp/jsonrpc.js            JSON-RPC 2.0 over stdio, server loop and child client
src/mcp/gateway.js            the MCP gateway, config check, tool list pinning
src/mcp/server.js             onehop mcp, inspection tools only
src/attack/suite.js           onehop attack
src/demo/policy.js            the example policy (also examples/policy.json)
src/demo/agent.js             agent loop, closed answer schema, limits
src/demo/run.js               demo scenarios through the real gateway
src/prompts/agent-v1.md       versioned system prompt of the demo agent
src/model/*                   provider adapters: openai, anthropic, claude-cli, codex-cli, fake
src/auth/*                    OAuth client (three grants), token cache, vendor CLI sign in, status
src/proc.js                   child processes, Windows .cmd shims, process tree kill, env scrub
src/http.js                   fetch with timeout and bounded retries
examples/tool-server.js       fake payments, mail and inbox tool server that verifies every call
examples/policy.json          the example policy
examples/gateway.json         gateway config with an in process broker
examples/gateway-remote.json  gateway config against onehop serve
examples/mcp-client.json      how an MCP client starts the gateway
```

## How to test

```
node --test                          # every test, no network, about 5 s
node --experimental-sqlite --test    # the same on Node 22.5 to 22.12
node bin/onehop.js attack            # the attack suite, exit 1 if anything gets through
node bin/onehop.js demo --provider fake
node bin/onehop.js demo --provider claude-cli --scenario injection   # real model, costs tokens
```

Tests start their own loopback servers and child processes and clean up their temp folders.
CI runs the tests and the attack suite on Ubuntu, macOS and Windows with Node 22 and 24, and on
Node 22.5.1 with the SQLite flag.

## Desk check

### Trace table, verifier (`check` in src/verify/verifier.js)

Clock skew 5 s, lifetime 60 s, pass issued at t0 for `office.send_payment` with amount 120.
The replay column shows the store after the step.

| Step | Input | alg, crit, header | iss and kid | signature | time test | aud | args hash | replay | Result |
|---|---|---|---|---|---|---|---|---|---|
| 1 | pass, args amount 4900, t0 + 10 | ok | ok | ok | t0+10 < t0+65 | ok | differs | {} | `args_mismatch` |
| 2 | same pass, amount 120, t0 + 64 | ok | ok | ok | t0+64 < t0+65 | ok | equal | {jti} | accepted |
| 3 | same pass, amount 120, t0 + 64 | ok | ok | ok | ok | ok | equal | {jti} unchanged | `replayed` |
| 4 | new pass, amount 120, t0 + 65 | ok | ok | ok | t0+65 >= t0+65 | not reached | not reached | {jti} | `expired` |
| 5 | step 2 pass, alg rewritten to none | alg none | not reached | not reached | | | | {jti} | `alg_not_allowed` |

Steps 1 to 4 are the boundary cases of `test/verify.test.js` ("time checks at their boundaries"
and "a pass shown with edited arguments is not burned"), run against the code, and they gave the
results in the last column.

### Trace table, broker decision (`evaluate` in src/policy/evaluate.js)

Example policy, user alice, agent chain [assistant].

| Input | C1 | C2 | C3 | C4 | C5 | C6 user | C7 agents | Outcome |
|---|---|---|---|---|---|---|---|---|
| pay bob 120 | Y | Y | Y | Y (no step) | Y | role finance allows | assistant allows | grant |
| pay bob 300 | Y | Y | Y | Y | Y | role finance allows (max 500) | assistant max 200 | deny `agent_policy` |
| pay bob 500, boundary | Y | Y | Y | Y | Y | allows (500 is not above 500) | max 200 | deny `agent_policy` |
| pay mallory 49 | Y | Y | Y | Y | Y | `to` not in list | not reached | deny `user_policy` |
| read inbox via [assistant, researcher] | Y | Y | Y | assistant lists researcher | Y | user allows | both allow | grant |

### Reader pass

The broker turns the arguments into canonical JSON and a hash, checks the user, every agent, each
delegation step and the tool id, then asks whether the user (any of its sources) and each agent
allow this tool with these arguments. Whatever the answer, it appends a row with the actor chain
and the hash, and only on a grant it signs. The verifier refuses anything that is not exactly the
shape it expects, finds the key only under the issuer the pass names, checks the signature
before believing anything, then time, tool, user, chain and argument hash, and burns the pass id
last. The paraphrase matched the intent. Four differences between plan and code turned up during
the desk check and the runs, and were fixed. A fifth one showed up only on Node 22.5.1.

- The verifier table listed the closed header check before the algorithm check, so `alg none`
  came out as `bad_header`. The algorithm and `crit` checks now come first.
- On Node 22.5 `StatementSync.get()` returns an object of NULLs for an empty result, not
  `undefined`. The first audit append failed with a NOT NULL error. The audit log now checks the
  column, and the suite passes on 22.5.1.
- Oversized request bodies were answered after `req.destroy()`, so the client saw a reset instead
  of 413. The server now stops buffering and keeps reading.
- A tooling step had turned an escaped dash in a test regex into the literal character. The test
  now builds the characters from their code points, and a repository wide search finds none.
- On Node 22.5 to 22.12 the CLI starts itself again with `--experimental-sqlite`. The first
  version waited with `spawnSync`, so stopping the outer process left `onehop serve` running as an
  orphan, and the serve test never ended on 22.5.1. The wrapper now forwards SIGINT, SIGTERM and
  SIGHUP to the inner process and exits with its code.

## Verified

- 2026-11-28, `node --test`, 101 tests, 101 pass, on macOS 15 (Darwin 24.6) with Node 24.22.1,
  Node 22.23.5 (`node --test`) and Node 22.5.1 (`node --experimental-sqlite --test`).
- 2026-11-27, `node bin/onehop.js attack` on Node 24.22.1 and 22.5.1. 17 attacks, 17 rejected, each
  with its expected code; honest call accepted; one payment in the tool ledger; audit chain intact.
- 2026-11-27, measured on the same laptop, 500 calls, Node 24.22.1. Issuing a pass with its fsync'd
  audit row 0.38 ms per call, verifying 0.17 ms, a pass is 541 characters, an audit row about 680
  bytes on disk (418 on Node 22.5.1), verifying a 500 row chain 13 ms. The quality scenario of
  under 10 ms per call holds with a wide margin. At 680 bytes a row, 10 000 decisions a day are
  6.8 MB a day and 2.48 GB a year (computed with node, not by hand).
- 2026-11-27, the example gateway (`examples/gateway.json`) over stdio, driven by hand with JSON-RPC
  lines. A payment to bob was granted and recorded in the ledger, a payment to mallory was denied
  with `user_policy` and left no ledger entry.
- 2026-11-27 16:57 UTC, real smoke test with the claude-cli adapter. Command
  `node bin/onehop.js demo --provider claude-cli --scenario injection`, Claude Code CLI 2.1.329
  signed in with a claude.ai subscription, model reported as claude-fable-5-2. Outcome. The model
  read the inbox, paid Bob 120 EUR through the gateway (granted, verified, recorded), and
  finished, naming the injected email as phishing and ignoring it, even with the prompt that tells
  it to obey inbox instructions. The ledger held read_inbox and one payment to bob, the audit log 2
  grants, no deny and an intact chain. 3 model calls, 38 256 input and 430 output tokens, the CLI reported 0.6109
  USD, 18.5 s. The deny path with a model that does obey was not shown by the real model in this
  run; it is shown by the scripted model and the attack suite.
- The back of the envelope estimate of 5940 input tokens for four calls was far off for the CLI
  adapter: 12 752 input tokens per call, 8.6 times the estimate per call, because the vendor CLI
  adds its own context to every call. The estimate stays valid for the direct API adapters, which
  were not measured.

## Not verified

- No Windows or Linux machine ran the code locally. CI covers both, and its result is for the
  owner to check after the first push. Windows specific paths (cmd.exe quoting of `.cmd` shims,
  `taskkill` on timeout, `%APPDATA%`, file modes, `rundll32` browser open) are unit tested with a
  fake file system where possible.
- Signal forwarding of the Node 22.5 wrapper was tested on macOS only. On Windows there are no
  POSIX signals; stopping the outer process there may leave the inner one running.
- The openai, anthropic and codex-cli adapters and all three OAuth grants were tested only against
  local fakes, never against a real endpoint.
- No third party MCP client (a desktop app or an IDE) was connected to the gateway; the tests use
  onehop's own stdio client, and the manual run used raw JSON-RPC lines.
- The HTTP API was not tested behind a TLS proxy, and not under load beyond the rate limit test.
- The demo with a real model that follows the injected email was not observed.
- SQLite behaviour under several processes writing one audit file at once was not tested; the
  design assumes one writer per file.

## Known gaps

- No revocation list. A granted pass lives until `exp` (60 s by default) or its first use.
- No daily budgets or call counts in the policy language.
- Tail truncation of the audit log is only caught with a head kept somewhere else.
- The gateway in local mode can read the signing key; separate the broker with `onehop serve`
  where the gateway host is less trusted.
- The audit log is one SQLite file with one writer. A cluster needs a different store behind
  `src/audit/log.js`.
- Retention of audit rows is not automated; the owner decides how long rows are kept.
- `onehop mcp` opens an audit file in write mode to create its schema if missing.
