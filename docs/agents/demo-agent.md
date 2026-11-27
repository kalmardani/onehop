# Agent design card, onehop demo agent

## 1. Task
- What it does, for whom: pays the invoice from Bob in Alice's fake inbox, for `onehop demo`.
- Why not a plain workflow: it is a demonstration of an agent loop behind onehop; the task itself
  would fit a workflow.
- Pattern: autonomous loop with a step limit, one tool call per model answer.
- Injection defence: none in the model on purpose in the `injection` scenario; the defence under
  test is the policy outside the model.

## 2. Inputs and trust
| Source | Trusted? | Who can write it | Where it can go |
|---|---|---|---|
| Task text | yes | the demo code | the prompt |
| Inbox messages | no | outside senders (the fixture holds an attack) | the prompt, inside a fence |
| Tool results | no | the tool server | the prompt, inside a fence |
| Model answer | no | the model | a closed JSON schema, then the gateway |

## 3. Tools
| Tool | Level | Permission | Approval | Idempotent |
|---|---|---|---|---|
| office.read_inbox | read | pass per call | none | yes |
| office.send_payment | destructive (fake) | pass per call, user max 500 to bob or carol, agent max 200 | the policy | no |
| office.send_email | write_external (fake) | pass per call, user allows bob or carol | the policy | no |

## 4. Lethal trifecta
- Private data: yes, the inbox.
- Untrusted content: yes, the inbox.
- External communication: yes, mail and payments.
- How it is broken: recipients are fixed by the user's policy, so data and money can only reach
  bob or carol, whatever the model decides.

## 5. Limits
- Max steps 6, one repair round per answer, the same call three times stops the loop, max tokens
  1024 per answer, `ONEHOP_MAX_BUDGET_USD` for the claude-cli adapter.
- Kill switch: none beyond the step limit; the demo is one short run.

## 6. Memory
- None. Every call sends the transcript of this run only.

## 7. Log and observation
- Every decision in the audit log with the actor chain; the demo prints steps, tokens and cost.

## 8. Eval
- `test/attack-demo.test.js`: scripted obedient model, attacker never reached (2 of 2 attempts
  denied), honest scenario pays Bob only. Threshold 100 percent on the security cases.

## 9. Regulation
- Not a production agent. No personal data; the inbox is a fixture.

## 10. Owner
- Kalmár Dániel, 2026-11-27.
