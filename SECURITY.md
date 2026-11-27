# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub's "Report a vulnerability" form on the
repository's Security tab, not in a public issue. Include the version, the command or code you
ran and a pass, policy or log that shows the problem, with keys and tokens removed. You will get an
answer within a week.

## Supported versions

Only the latest 0.x release gets fixes.

## Threat model summary

onehop signs permissions for AI agent tool calls and checks them before tools act. It reads
untrusted tool call requests (model output), untrusted passes (anything presented to a tool) and,
in the demo, untrusted model answers and tool output.

| Risk | What onehop does |
|---|---|
| An injected or confused model asks for more than the user allows | The policy decides outside the model. The user and every agent in the chain must allow the exact tool and arguments |
| The model claims to act for another user | The user and agents come from the gateway config or the broker client token, never from the request |
| A pass is replayed, edited, moved to another tool or user | One use (`jti` store), argument hash, `aud`, `sub` checked against the session user |
| JWT tricks (`alg none`, HMAC with the public key, `kid` or `jku` tricks, extra claims) | One fixed algorithm, closed header and claim sets, key sets only from files, keys bound to their issuer |
| A key from another broker or one the attacker made | Keys are looked up only in the key set of the issuer the pass names |
| Nobody can say who allowed an action | Every decision, granted or denied, is an audit row with user and actor chain; the pass carries the decision id |
| Audit rows edited | Hash chain and `onehop audit verify`; external head for removed tail rows |
| The signing key leaks | Mode 0600 key file, tool servers get only the public JWKS, rotation and early retirement, the key never enters a model context or a tool server environment |
| The broker HTTP API is reached from a browser or another host | Loopback by default, Origin refused, Host checked on loopback, client tokens stored as hashes, rate limit |
| An agent mints its own pass through MCP | The onehop MCP server has no issuing tool |
| A changed tool description in a downstream MCP server | Optional tool list pin in the gateway config |

## Known limits

A granted pass cannot be revoked before it expires; keep the lifetime short. Tail truncation of
the audit log is only detected against a head hash kept elsewhere. In local mode the gateway
process can read the signing key. The HTTP API has no TLS of its own. The demo sends prompts and
the fixture inbox to the model provider you choose.

onehop uses a vendor subscription only by starting that vendor's official CLI. It never reads the
credentials those CLIs store. Both CLIs run from an empty temporary folder, so the instruction
files of the folder you work in are not sent to the model, while the user level settings of each
CLI still load.
