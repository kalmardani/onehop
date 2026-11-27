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
| three base64url parts, size cap | `malformed` |
| header is a closed set, `typ` | `bad_header` |
| `alg` equals the configured algorithm | `alg_not_allowed` |
| `crit` present | `crit_unsupported` |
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
it.
