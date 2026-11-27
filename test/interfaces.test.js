// The CLI as a process and the `onehop mcp` inspection server.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createMcpHandler, TOOLS } from '../src/mcp/server.js';
import { main } from '../src/cli.js';
import { world, PAY, BIN, ROOT, tmpDir, rmDir } from './_helpers.js';

function cli(args, { cwd, input, env } = {}) {
  const e = { ...process.env, ...env };
  delete e.NODE_TEST_CONTEXT;
  const r = spawnSync(process.execPath, [BIN, ...args], { cwd, input, env: e, encoding: 'utf8', timeout: 60_000 });
  return { code: r.status, out: r.stdout, err: r.stderr };
}

test('CLI: keys, policy check, issue, verify, audit, end to end with exit codes', { timeout: 90_000 }, () => {
  const dir = tmpDir();
  try {
    const policy = path.join(ROOT, 'examples', 'policy.json');
    let r = cli(['keys', 'init', '--dir', 'keys', '--issuer', 'onehop:cli'], { cwd: dir });
    assert.equal(r.code, 0, r.err);
    assert.match(r.out, /issuer onehop:cli/);
    r = cli(['policy', 'check', policy], { cwd: dir });
    assert.equal(r.code, 0, r.err);
    assert.match(r.out, /policy valid, 2 users, 2 agents, 1 roles/);
    r = cli(['policy', 'check', policy, '--user', 'alice', '--agent', 'assistant', '--tool', 'office.send_payment', '--args', JSON.stringify({ ...PAY, amount: 300 })], { cwd: dir });
    assert.equal(r.code, 3);
    assert.match(r.out, /decision deny \(agent_policy\)/);

    const common = ['--keys', 'keys', '--policy', policy, '--audit', 'audit.sqlite', '--user', 'alice', '--agent', 'assistant', '--tool', 'office.send_payment'];
    fs.writeFileSync(path.join(dir, 'args.json'), `${JSON.stringify(PAY)}\r\n`);
    r = cli(['issue', ...common, '--args', '@args.json'], { cwd: dir });
    assert.equal(r.code, 0, r.err);
    const pass = r.out.trim();
    assert.match(pass, /^eyJ[\w-]+\.[\w-]+\.[\w-]+$/);
    assert.match(r.err, /granted, decision dec_/);
    r = cli(['issue', ...common, '--args', JSON.stringify({ ...PAY, to: 'mallory@evil.example' })], { cwd: dir });
    assert.equal(r.code, 3);
    assert.match(r.err, /denied \(user_policy\)/);

    const vargs = ['--jwks', 'keys/jwks.json', '--tool', 'office.send_payment', '--args', JSON.stringify(PAY), '--replay-db', 'used.sqlite'];
    r = cli(['verify', '--inspect', pass, '--jwks', 'keys/jwks.json'], { cwd: dir });
    assert.equal(r.code, 0, r.err);
    assert.match(r.out, /inspected, not burned/);
    r = cli(['verify', '-', ...vargs], { cwd: dir, input: `${pass}\n` });
    assert.equal(r.code, 0, r.err);
    assert.match(r.out, /valid: alice via assistant for office\.send_payment/);
    r = cli(['verify', pass, ...vargs], { cwd: dir });
    assert.equal(r.code, 3);
    assert.match(r.err, /rejected: replayed/);
    r = cli(['verify', pass, '--jwks', 'keys/jwks.json', '--tool', 'office.send_payment', '--args', '{"amount":1}', '--json'], { cwd: dir });
    assert.equal(JSON.parse(r.out).code, 'args_mismatch');

    r = cli(['audit', 'verify', '--db', 'audit.sqlite'], { cwd: dir });
    assert.equal(r.code, 0, r.err);
    assert.match(r.out, /intact, 2 rows/);
    r = cli(['audit', 'list', '--db', 'audit.sqlite', '--json'], { cwd: dir });
    assert.deepEqual(JSON.parse(r.out).map((x) => x.outcome), ['deny', 'grant']);
    r = cli(['audit', 'head', '--db', 'audit.sqlite'], { cwd: dir });
    assert.match(r.out, /^[0-9a-f]{64} 2\n$/);

    r = cli(['keys', 'rotate', '--dir', 'keys'], { cwd: dir });
    assert.equal(r.code, 0);
    assert.match(r.out, /previous/);
    r = cli(['clients', 'add', '--file', 'clients.json', '--user', 'alice', '--agent', 'assistant'], { cwd: dir });
    assert.match(r.out, /^ohc_/);
    r = cli(['clients', 'list', '--file', 'clients.json', '--json'], { cwd: dir });
    assert.ok(!r.out.includes('token_sha256'));
  } finally {
    rmDir(dir);
  }
});

test('CLI: usage errors, help, version, unknown commands', async () => {
  const out = [];
  const err = [];
  const io = { stdout: (s) => out.push(s), stderr: (s) => err.push(s), env: {}, cwd: process.cwd() };
  assert.equal(await main(['--version'], io), 0);
  assert.match(out.join(''), /^\d+\.\d+\.\d+\n$/);
  assert.equal(await main([], io), 0);
  assert.match(out.join(''), /onehop mcp gateway --config FILE/);
  assert.equal(await main(['frobnicate'], io), 2);
  assert.equal(await main(['issue'], io), 2);
  assert.equal(await main(['--nope'], io), 2);
  assert.equal(await main(['keys', 'list', '--dir', '/no/such/dir'], io), 1);
  assert.match(err.join(''), /no key directory/);
  const dashes = new RegExp(`[${String.fromCharCode(0x2013)}${String.fromCharCode(0x2014)}]`);
  assert.ok(!dashes.test(out.join('') + err.join('')), 'no dash characters in CLI text');
});

test('CLI: attack and demo commands exit 0 when everything holds', { timeout: 90_000 }, () => {
  let r = cli(['attack']);
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /0 got through/);
  r = cli(['demo', '--provider', 'fake', '--scenario', 'injection']);
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /attacker reached: no, Bob paid: yes/);
});

test('onehop mcp: no tool can issue a pass, every tool is read only', () => {
  assert.deepEqual(TOOLS.map((t) => t.name), ['policy_check', 'inspect_pass', 'audit_verify', 'audit_recent']);
  for (const t of TOOLS) {
    assert.equal(t.annotations.readOnlyHint, true);
    assert.doesNotMatch(`${t.name} ${t.description}`, /\bissue (a|the) pass\b(?! without)/i);
  }
});

test('onehop mcp: policy check, inspect without burning, audit, and the root limit', async () => {
  const w = world();
  try {
    fs.writeFileSync(path.join(w.dir, 'policy.json'), JSON.stringify(w.policy));
    const handle = createMcpHandler({ env: {}, cwd: w.dir });
    const call = async (name, args) => (await handle({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } })).result;
    const init = await handle({ jsonrpc: '2.0', id: 0, method: 'initialize', params: { protocolVersion: '2025-06-18' } });
    assert.equal(init.result.protocolVersion, '2025-06-18');
    let r = await call('policy_check', { policy_path: 'policy.json', user: 'alice', agents: ['assistant'], tool: 'office.send_payment', arguments: { ...PAY, amount: 300 } });
    assert.equal(r.structuredContent.decision.code, 'agent_policy');
    const p = w.issue().pass;
    r = await call('inspect_pass', { pass: p, jwks_path: 'keys/jwks.json' });
    assert.equal(r.structuredContent.valid, true);
    assert.equal(w.verifier.verify(p, { audience: 'office.send_payment', args: PAY }).sub, 'alice', 'inspect did not burn it');
    r = await call('inspect_pass', { pass: `${p.slice(0, -4)}AAAA`, jwks_path: 'keys/jwks.json' });
    assert.equal(r.structuredContent.code, 'bad_signature');
    r = await call('audit_verify', { audit_path: 'audit.sqlite' });
    assert.equal(r.structuredContent.ok, true);
    r = await call('audit_recent', { audit_path: 'audit.sqlite', limit: 5 });
    assert.equal(r.structuredContent.rows.length, 1);
    r = await call('policy_check', { policy_path: path.join(ROOT, 'examples', 'policy.json') });
    assert.equal(r.isError, true);
    assert.match(r.content[0].text, /outside the allowed roots/);
    r = await call('audit_verify', { audit_path: 'audit.sqlite', sneaky: 1 });
    assert.match(r.content[0].text, /unknown argument/);
    const list = await handle({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    assert.equal(list.result.tools.length, 4);
    assert.equal((await handle({ jsonrpc: '2.0', id: 3, method: 'nope' })).error.code, -32601);
    assert.equal((await handle({ id: 4 })).error.code, -32600);
  } finally {
    w.close();
  }
});

test('CLI: onehop serve answers on loopback with the client token', { timeout: 60_000 }, async () => {
  const { spawn } = await import('node:child_process');
  const dir = tmpDir();
  let child;
  try {
    assert.equal(cli(['keys', 'init', '--dir', 'keys', '--issuer', 'onehop:serve'], { cwd: dir }).code, 0);
    const token = cli(['clients', 'add', '--file', 'clients.json', '--user', 'alice', '--agent', 'assistant'], { cwd: dir }).out.trim();
    const env = { ...process.env };
    delete env.NODE_TEST_CONTEXT;
    child = spawn(process.execPath, [BIN, 'serve', '--keys', 'keys', '--policy', path.join(ROOT, 'examples', 'policy.json'), '--audit', 'audit.sqlite', '--clients', 'clients.json', '--port', '0'], { cwd: dir, env });
    const base = await new Promise((resolve, reject) => {
      let buf = '';
      child.stderr.on('data', (d) => {
        buf += d;
        const m = buf.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
        if (m) resolve(m[1]);
      });
      child.on('exit', () => reject(new Error(`serve exited: ${buf}`)));
    });
    const r = await fetch(`${base}/v1/passes`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` }, body: JSON.stringify({ tool: 'office.send_payment', args: PAY }) });
    assert.equal(r.status, 200);
    assert.equal((await r.json()).granted, true);
    const jwks = await (await fetch(`${base}/v1/jwks`)).json();
    assert.equal(jwks.issuer, 'onehop:serve');
  } finally {
    if (child && child.exitCode === null) {
      const gone = new Promise((r) => child.once('exit', r));
      child.kill();
      await gone;
    }
    rmDir(dir);
  }
});
