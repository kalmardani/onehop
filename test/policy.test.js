// Policy schema and the broker decision table, one test per column.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { validatePolicy, PolicyError, loadPolicy } from '../src/policy/schema.js';
import { evaluate, checkValue } from '../src/policy/evaluate.js';
import { EXAMPLE_POLICY } from '../src/demo/policy.js';
import { ROOT, PAY } from './_helpers.js';

const policy = () => validatePolicy(structuredClone(EXAMPLE_POLICY));
const req = (over = {}) => ({ sub: 'alice', actors: ['assistant'], tool: 'office.send_payment', args: { ...PAY }, ...over });

test('examples/policy.json is the example policy and is valid', () => {
  const file = loadPolicy(path.join(ROOT, 'examples', 'policy.json'));
  assert.deepEqual(JSON.parse(JSON.stringify(file)), EXAMPLE_POLICY);
  assert.match(file.hash, /^[0-9a-f]{64}$/);
  assert.equal(file.hash, policy().hash);
});

test('schema: unknown keys and typos anywhere are errors, all problems are listed', () => {
  const bad = structuredClone(EXAMPLE_POLICY);
  bad.extra = 1;
  bad.roles.finance.tools['office.send_payment'].amount.maxx = 5;
  bad.users.alice.roles.push('nobody');
  bad.agents.assistant.delegate_to.push('ghost');
  bad.agents.researcher.tools['not-a-tool'] = true;
  bad.users.alice.tools['office.send_email'].to = { min: 1, prefix: 'x' };
  const err = (() => {
    try {
      validatePolicy(bad);
    } catch (e) {
      return e;
    }
  })();
  assert.ok(err instanceof PolicyError);
  const all = err.problems.join('\n');
  for (const re of [/policy has an unknown key "extra"/, /unknown key "maxx"/, /unknown role "nobody"/, /unknown agent "ghost"/, /not a tool id/, /mixes number and string limits/]) assert.match(all, re);
});

test('schema: more rules', () => {
  const base = () => ({ version: 1, users: { u: {} }, agents: { a: { tools: {} } } });
  assert.doesNotThrow(() => validatePolicy(base()));
  const cases = [
    [(p) => (p.version = 2), /version must be 1/],
    [(p) => (p.agents.a = {}), /tools is required/],
    [(p) => (p.agents.u = { tools: {} }), /also an agent/],
    [(p) => (p.agents.a.delegate_to = ['a']), /names the agent itself/],
    [(p) => (p.agents.a.tools['s.t'] = { x: { min: 5, max: 1 } }), /min is above max/],
    [(p) => (p.agents.a.tools['s.t'] = { x: { type: 'string', max: 1 } }), /min or max on a non number type/],
    [(p) => (p.agents.a.tools['s.t'] = { x: { pathPrefix: ['/a/../b'] } }), /pathPrefix entries/],
    [(p) => (p.agents.a.tools['s.t'] = { x: { pathPrefix: ['relative/'] } }), /pathPrefix entries/],
    [(p) => (p.agents.a.tools['s.t'] = { x: { enum: [] } }), /non empty array/],
    [(p) => (p.agents.a.tools['s.t'] = { 'bad name': {} }), /invalid argument name/],
    [(p) => (p.agents.a.tools['s.t'] = 'yes'), /must be true or an object/],
    [(p) => (p.users['bad user'] = {}), /not a valid user id/],
  ];
  for (const [change, re] of cases) {
    const p = base();
    change(p);
    assert.throws(() => validatePolicy(p), re, String(re));
  }
});

test('decision table R1, arguments that do not canonicalise or are not an object', () => {
  assert.equal(evaluate(policy(), req({ args: [] })).code, 'bad_args');
  assert.equal(evaluate(policy(), req({ args: null })).code, 'bad_args');
});

test('decision table R2 to R5, identity, delegation and tool id', () => {
  assert.equal(evaluate(policy(), req({ sub: 'mallory' })).code, 'unknown_user');
  assert.equal(evaluate(policy(), req({ actors: ['ghost'] })).code, 'unknown_agent');
  assert.equal(evaluate(policy(), req({ actors: [] })).code, 'unknown_agent');
  assert.equal(evaluate(policy(), req({ actors: ['researcher', 'assistant'] })).code, 'delegation_denied');
  assert.equal(evaluate(policy(), req({ actors: ['assistant', 'assistant'] })).code, 'unknown_agent');
  assert.equal(evaluate(policy(), req({ tool: 'no-dot' })).code, 'bad_tool');
  // A policy key cannot be reached through the prototype.
  assert.equal(evaluate(policy(), req({ sub: '__proto__' })).code, 'unknown_user');
  assert.equal(evaluate(policy(), req({ sub: 'constructor' })).code, 'unknown_user');
});

test('decision table R6 and R7, the intersection of user and agent rules', () => {
  // the user allows 500, the agent 200
  assert.equal(evaluate(policy(), req({ args: { ...PAY, amount: 300 } })).code, 'agent_policy');
  assert.equal(evaluate(policy(), req({ args: { ...PAY, amount: 900 } })).code, 'user_policy');
  // the agent allows any recipient, the user only bob and carol
  const d = evaluate(policy(), req({ args: { ...PAY, to: 'mallory@evil.example' } }));
  assert.deepEqual([d.code, d.detail], ['user_policy', 'role finance: to is not in the allowed list']);
  assert.ok(!d.detail.includes('mallory'), 'the reason never repeats the value');
  // a delegated agent cannot do more than its own allowlist, even if the first agent could
  assert.equal(evaluate(policy(), req({ actors: ['assistant', 'researcher'] })).code, 'agent_policy');
  assert.equal(evaluate(policy(), req({ actors: ['assistant', 'researcher'], tool: 'office.read_inbox', args: {} })).outcome, 'grant');
  // an argument nobody named is refused
  assert.equal(evaluate(policy(), req({ args: { ...PAY, note: 'x' } })).code, 'user_policy');
  // a tool the user has but the agent does not
  const p = policy();
  delete p.agents.assistant.tools['office.send_email'];
  assert.equal(evaluate(p, req({ tool: 'office.send_email', args: { to: 'bob@example.com', subject: 's', body: 'b' } })).code, 'agent_policy');
  // required arguments
  const { currency, ...noCurrency } = PAY;
  assert.equal(evaluate(policy(), req({ args: noCurrency })).code, 'user_policy');
  assert.equal(currency, 'EUR');
});

test('decision table R8, grant names the rule sources', () => {
  const d = evaluate(policy(), req());
  assert.equal(d.outcome, 'grant');
  assert.equal(d.detail, 'allowed by role finance and agent assistant');
  const r = evaluate(policy(), req({ tool: 'office.read_inbox', args: {}, actors: ['assistant', 'researcher'] }));
  assert.equal(r.detail, 'allowed by user alice and agents assistant, researcher');
});

test('roles are a union inside one principal: one allowing source is enough', () => {
  const p = validatePolicy({
    version: 1,
    roles: { small: { tools: { 's.pay': { amount: { max: 10 } } } }, big: { tools: { 's.pay': { amount: { max: 1000 } } } } },
    users: { u: { roles: ['small', 'big'] } },
    agents: { a: { tools: { 's.pay': true } } },
  });
  assert.equal(evaluate(p, { sub: 'u', actors: ['a'], tool: 's.pay', args: { amount: 500 } }).outcome, 'grant');
  assert.equal(evaluate(p, { sub: 'u', actors: ['a'], tool: 's.pay', args: { amount: 5000 } }).code, 'user_policy');
});

test('constraint checks, boundaries included', () => {
  assert.equal(checkValue({ max: 200 }, 200, 'n'), null);
  assert.match(checkValue({ max: 200 }, 200.5, 'n'), /above the maximum 200/);
  assert.match(checkValue({ min: 1 }, 0, 'n'), /below the minimum 1/);
  assert.match(checkValue({ max: 5 }, '4', 'n'), /must be a number/);
  assert.match(checkValue({ type: 'integer' }, 1.5, 'n'), /type integer/);
  assert.equal(checkValue({ type: 'integer' }, 2, 'n'), null);
  assert.match(checkValue({ const: 'EUR' }, 'USD', 'c'), /fixed value/);
  assert.equal(checkValue({ maxLength: 3 }, 'abc', 's'), null);
  assert.match(checkValue({ maxLength: 3 }, 'abcd', 's'), /longer than 3/);
  assert.equal(checkValue({ maxLength: 1 }, String.fromCodePoint(0x1f600), 's'), null, 'length counts code points');
  assert.match(checkValue({ prefix: 'INV-' }, 'X-INV-1', 's'), /prefix/);
  const pp = { pathPrefix: ['/reports/'] };
  assert.equal(checkValue(pp, '/reports/q1.csv', 'p'), null);
  assert.equal(checkValue(pp, '/reports', 'p'), null);
  for (const bad of ['/reports/../etc/passwd', '/reportsX/a', '/reports//a', 'reports/a', '/reports/a\\..\\b', '/reports/./a']) {
    assert.ok(checkValue(pp, bad, 'p'), bad);
  }
  assert.equal(checkValue({ pathPrefix: ['/'] }, '/anything/at/all', 'p'), null);
  assert.equal(checkValue({ enum: [1, 2] }, '1', 'e') !== null, true, 'enum compares strictly');
});

test('the policy file loader reports unreadable files as a policy error', () => {
  assert.throws(() => loadPolicy(path.join(ROOT, 'nope.json')), PolicyError);
  assert.ok(fs.existsSync(path.join(ROOT, 'examples', 'policy.json')));
});
