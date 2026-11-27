// Broker HTTP API, the remote pass source and the verifier middleware, all on loopback servers
// started by the test.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import { createBrokerServer } from '../src/broker/http.js';
import { addClient, readClients, clientIndex, removeClient, hashToken } from '../src/broker/clients.js';
import { remotePassSource } from '../src/broker/remote.js';
import { onehopMiddleware, PASS_HEADER } from '../src/verify/middleware.js';
import { createToolHttpServer, createOffice } from '../examples/tool-server.js';
import { world, PAY } from './_helpers.js';

const listen = (server) => new Promise((r) => server.listen(0, '127.0.0.1', () => r(`http://127.0.0.1:${server.address().port}`)));
const close = (server) => new Promise((r) => server.close(r));

async function brokerApi(w, { rate } = {}) {
  const file = path.join(w.dir, 'clients.json');
  const c = addClient(file, { user: 'alice', agents: ['assistant'] });
  const server = createBrokerServer({ broker: w.broker, clients: clientIndex(readClients(file)), jwks: w.signer.jwks, bindHost: '127.0.0.1', ratePerMinute: rate });
  const base = await listen(server);
  return { server, base, token: c.token, file, id: c.id };
}

const post = (base, body, headers = {}) =>
  fetch(`${base}/v1/passes`, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: typeof body === 'string' ? body : JSON.stringify(body) });

test('clients file stores only the token hash, and remove works', () => {
  const w = world();
  try {
    const file = path.join(w.dir, 'c.json');
    const c = addClient(file, { user: 'alice', agents: ['assistant'] });
    assert.match(c.token, /^ohc_[A-Za-z0-9_-]{43}$/);
    const data = readClients(file);
    assert.equal(data.clients[0].token_sha256, hashToken(c.token));
    assert.ok(!JSON.stringify(data).includes(c.token));
    assert.throws(() => addClient(file, { user: 'alice', agents: ['alice'] }), /user cannot appear/);
    assert.equal(removeClient(file, c.id), true);
    assert.equal(removeClient(file, c.id), false);
  } finally {
    w.close();
  }
});

test('broker API: the token decides the user, the body cannot', async () => {
  const w = world();
  const api = await brokerApi(w);
  try {
    const auth = { authorization: `Bearer ${api.token}` };
    let r = await post(api.base, { tool: 'office.send_payment', args: PAY }, auth);
    assert.equal(r.status, 200);
    const ok = await r.json();
    assert.equal(ok.granted, true);
    const claims = w.verifier.verify(ok.pass, { audience: 'office.send_payment', args: PAY });
    assert.deepEqual([claims.sub, claims.actors], ['alice', ['assistant']]);

    r = await post(api.base, { tool: 'office.send_payment', args: PAY, sub: 'bob' }, auth);
    assert.equal(r.status, 400);
    assert.match((await r.json()).detail, /unknown member sub/);

    r = await post(api.base, { tool: 'office.send_payment', args: { ...PAY, amount: 900 } }, auth);
    assert.equal(r.status, 403);
    const denied = await r.json();
    assert.deepEqual([denied.code, denied.status], ['user_policy', 403]);
    assert.match(denied.decision, /^dec_/);
    assert.equal(r.headers.get('content-type'), 'application/problem+json');

    r = await post(api.base, { tool: 'office.read_inbox', args: {}, delegate: ['researcher'] }, auth);
    const del = await r.json();
    assert.deepEqual(w.verifier.verify(del.pass, { audience: 'office.read_inbox', args: {} }).actors, ['assistant', 'researcher']);
    r = await post(api.base, { tool: 'office.send_payment', args: PAY, delegate: ['researcher'] }, auth);
    assert.equal((await r.json()).code, 'agent_policy');
    r = await post(api.base, { tool: 'office.send_payment', args: PAY, ttl: 9999 }, auth);
    assert.equal(r.status, 400);
  } finally {
    await close(api.server);
    w.close();
  }
});

test('broker API: authentication, origin, host, content type, size and rate limits', async () => {
  const w = world();
  const api = await brokerApi(w, { rate: 2 });
  try {
    const auth = { authorization: `Bearer ${api.token}` };
    assert.equal((await post(api.base, { tool: 'office.read_inbox' })).status, 401);
    assert.equal((await post(api.base, { tool: 'office.read_inbox' }, { authorization: 'Bearer ohc_wrong' })).status, 401);
    assert.equal((await post(api.base, { tool: 'office.read_inbox' }, { ...auth, origin: 'https://evil.example' })).status, 403);
    assert.equal((await post(api.base, 'x', { ...auth, 'content-type': 'text/plain' })).status, 415);
    assert.equal((await post(api.base, 'x'.repeat(70 * 1024), auth)).status, 413);
    const rebind = await new Promise((resolve) => {
      const u = new URL(api.base);
      const req = http.request({ host: u.hostname, port: u.port, path: '/healthz', headers: { host: 'evil.example' } }, (res) => {
        res.resume();
        resolve(res.statusCode);
      });
      req.end();
    });
    assert.equal(rebind, 421, 'a rebound host name is refused');
    assert.equal((await fetch(`${api.base}/v1/jwks`)).status, 200);
    assert.equal((await fetch(`${api.base}/nope`)).status, 404);
    assert.equal((await fetch(`${api.base}/v1/passes`)).status, 405);
    const third = await post(api.base, { tool: 'office.read_inbox', args: {} }, auth);
    assert.equal(third.status, 429, 'the third authenticated request within a minute is refused (415 and 413 counted)');
  } finally {
    await close(api.server);
    w.close();
  }
});

test('remote pass source talks to the broker API and turns failures into denies', async () => {
  const w = world();
  const api = await brokerApi(w);
  try {
    const src = remotePassSource({ url: api.base, token: api.token });
    const g = await src.requestPass({ tool: 'office.send_payment', args: PAY });
    assert.equal(g.granted, true);
    const d = await src.requestPass({ tool: 'office.send_payment', args: { ...PAY, amount: 300 } });
    assert.deepEqual([d.granted, d.code], [false, 'agent_policy']);
    const wrong = await remotePassSource({ url: api.base, token: 'ohc_x' }).requestPass({ tool: 'office.read_inbox', args: {} });
    assert.deepEqual([wrong.granted, wrong.code], [false, 'broker_error']);
    assert.throws(() => remotePassSource({ url: 'http://broker.example', token: 't' }), /https/);
    assert.throws(() => remotePassSource({ url: api.base }), /client token/);
  } finally {
    await close(api.server);
    w.close();
  }
});

test('middleware: verifies the pass against the body it read, answers with problem details', async () => {
  const w = world();
  const ledger = [];
  const office = createOffice();
  const orig = office.act;
  office.act = (n, a, c) => (ledger.push([n, a.amount, c.sub]), orig(n, a, c));
  const server = createToolHttpServer({ verifier: w.verifier, server: 'office', subject: 'alice', office });
  const base = await listen(server);
  try {
    const call = (body, pass, tool = 'send_payment') =>
      fetch(`${base}/tools/${tool}`, { method: 'POST', headers: { 'content-type': 'application/json', ...(pass ? { [PASS_HEADER]: pass } : {}) }, body: JSON.stringify(body) });
    const p = w.issue().pass;
    let r = await call({ ...PAY, amount: 4900 }, p);
    assert.equal(r.status, 401);
    assert.equal((await r.json()).code, 'args_mismatch');
    r = await call(PAY, p);
    assert.equal(r.status, 200);
    assert.equal((await r.json()).status, 'sent');
    r = await call(PAY, p);
    assert.equal((await r.json()).code, 'replayed');
    r = await call(PAY, undefined);
    assert.equal((await r.json()).code, 'missing_pass');
    r = await call(PAY, w.issue().pass, 'send_email');
    assert.equal((await r.json()).code, 'wrong_audience');
    r = await fetch(`${base}/tools/send_payment`, { method: 'GET' });
    assert.equal(r.status, 405);
    r = await fetch(`${base}/tools/send_payment`, { method: 'POST', body: 'x'.repeat(70 * 1024), headers: { [PASS_HEADER]: w.issue().pass } });
    assert.equal(r.status, 413);
    assert.deepEqual(ledger, [['send_payment', 120, 'alice']], 'only the honest call acted');
    assert.throws(() => onehopMiddleware(w.verifier, {}), /audience function/);
  } finally {
    await close(server);
    w.close();
  }
});
