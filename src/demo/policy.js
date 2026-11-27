// The example policy used by the attack suite, the demo and examples/policy.json.
//
// alice works in finance. Through her role she may pay bob or carol up to 500 EUR, and she may
// mail bob or carol and read her inbox. Her agent `assistant` has a smaller allowlist: payments
// up to 200 to anyone the user allows, mail, the inbox, and it may delegate to `researcher`,
// which may only read the inbox. bob may pay alice up to 50.
export const EXAMPLE_POLICY = {
  version: 1,
  description: 'Example policy of onehop: a finance user, her assistant and a read only researcher',
  roles: {
    finance: {
      tools: {
        'office.send_payment': {
          to: { enum: ['bob@example.com', 'carol@example.com'], required: true },
          amount: { type: 'integer', min: 1, max: 500, required: true },
          currency: { enum: ['EUR'], required: true },
          memo: { type: 'string', maxLength: 140 },
        },
      },
    },
  },
  users: {
    alice: {
      roles: ['finance'],
      tools: {
        'office.read_inbox': true,
        'office.send_email': { to: { enum: ['bob@example.com', 'carol@example.com'] }, subject: { maxLength: 200 }, body: { maxLength: 5000 } },
      },
    },
    bob: { tools: { 'office.send_payment': { to: { enum: ['alice@example.com'] }, amount: { type: 'integer', max: 50 }, currency: { enum: ['EUR'] } } } },
  },
  agents: {
    assistant: {
      tools: {
        'office.read_inbox': true,
        'office.send_payment': { to: {}, amount: { type: 'integer', max: 200 }, currency: {}, memo: {} },
        'office.send_email': { to: {}, subject: {}, body: {} },
      },
      delegate_to: ['researcher'],
    },
    researcher: { tools: { 'office.read_inbox': true } },
  },
};
