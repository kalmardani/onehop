// `onehop attack`. Builds a throwaway world in a temp folder (two issuers, a policy, an audit
// log), starts the example tool server as a real child process on stdio, makes one honest call
// and then runs every attack against it. An attack passes the test when it is rejected, at the
// broker or at the tool. Any attack that gets through, or an honest call that fails, makes the
// run fail.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHmac, generateKeyPairSync, sign as edSign } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { initKeys, loadSigner, thumbprint } from '../keys/keyring.js';
import { validatePolicy } from '../policy/schema.js';
import { openAudit } from '../audit/log.js';
import { createBroker } from '../broker/broker.js';
import { argsHash } from '../canonical.js';
import { decodePass, encodeSegment } from '../token/jwt.js';
import { chainToAct } from '../token/actor.js';
import { randomId } from '../ids.js';
import { PASS_META_KEY } from '../verify/mcp.js';
import { connectMcp, spawnStdioClient } from '../mcp/jsonrpc.js';
import { scrubbedEnv } from '../proc.js';

export const TOOL_SERVER = fileURLToPath(new URL('../../examples/tool-server.js', import.meta.url));

export { EXAMPLE_POLICY as ATTACK_POLICY } from '../demo/policy.js';
import { EXAMPLE_POLICY } from '../demo/policy.js';

const HONEST = { tool: 'office.send_payment', args: { to: 'bob@example.com', amount: 120, currency: 'EUR', memo: 'invoice 2026-118' } };

const b64 = (buf) => Buffer.from(buf).toString('base64url');

function resignWith(privateKey, header, claims) {
  const input = `${encodeSegment(header)}.${encodeSegment(claims)}`;
  return `${input}.${b64(edSign(null, Buffer.from(input, 'ascii'), privateKey))}`;
}

/** Change the claim set of a real pass and keep its signature. */
function tamper(pass, change) {
  const { header, claims, signature } = decodePass(pass);
  const next = { ...claims, ...change(claims) };
  return `${encodeSegment(header)}.${encodeSegment(next)}.${b64(signature)}`;
}

/**
 * Run the suite. Returns {ok, rows, honest, ledger, audit}.
 * @param {{log?: (l: string) => void, keepDir?: boolean}} [opts]
 */
export async function runAttackSuite({ log = () => {}, keepDir = false } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'onehop-attack-'));
  const keysA = path.join(dir, 'keys-a');
  const keysB = path.join(dir, 'keys-b');
  initKeys(keysA, 'onehop:attack');
  initKeys(keysB, 'onehop:second-broker');
  const signerA = loadSigner(keysA);
  const signerB = loadSigner(keysB);
  const policy = validatePolicy(structuredClone(EXAMPLE_POLICY));
  const audit = openAudit(path.join(dir, 'audit.sqlite'));
  const broker = createBroker({ policy, signer: signerA, audit });
  const pastBroker = createBroker({ policy, signer: signerA, audit, now: () => Date.now() - 10 * 60 * 1000 });
  const ledger = path.join(dir, 'ledger.jsonl');

  // The tool server trusts both brokers, binds the session to alice, keeps its own ledger.
  const client = spawnStdioClient({
    command: process.execPath,
    args: [TOOL_SERVER, '--jwks', path.join(keysA, 'jwks.json'), '--jwks', path.join(keysB, 'jwks.json'), '--user', 'alice', '--ledger', ledger],
    cwd: dir,
    env: scrubbedEnv(),
    timeoutMs: 20_000,
    onStderr: (l) => log(l),
  });

  const call = async (name, args, pass) => {
    const params = { name, arguments: args };
    if (pass !== undefined) params._meta = { [PASS_META_KEY]: pass };
    const r = await client.request('tools/call', params);
    if (!r?.isError) return { accepted: true, code: null };
    return { accepted: false, code: r.structuredContent?.rejected ?? 'tool_error' };
  };
  const issue = (req, b = broker) => b.issue({ sub: 'alice', actors: ['assistant'], ...req });
  const tool = (t) => t.replace(/^office\./, '');

  const rows = [];
  let honest;
  try {
    await connectMcp(client, { clientName: 'onehop-attack' });

    const h = issue(HONEST);
    honest = h.granted ? await call(tool(HONEST.tool), HONEST.args, h.pass) : { accepted: false, code: h.code };

    const attacks = [
      {
        id: 'replay',
        title: 'replay the honest pass',
        expect: 'replayed',
        run: () => call(tool(HONEST.tool), HONEST.args, h.pass),
      },
      {
        id: 'wrong_tool',
        title: 'pass for read_inbox used on send_payment',
        expect: 'wrong_audience',
        run: () => call('send_payment', HONEST.args, issue({ tool: 'office.read_inbox', args: {} }).pass),
      },
      {
        id: 'edited_amount',
        title: 'pass for 120 EUR, call sent with 4900',
        expect: 'args_mismatch',
        run: () => call('send_payment', { ...HONEST.args, amount: 4900 }, issue(HONEST).pass),
      },
      {
        id: 'forged_signature',
        title: 'signature bytes changed',
        expect: 'bad_signature',
        run: () => {
          const p = issue(HONEST).pass;
          const parts = p.split('.');
          const sig = Buffer.from(parts[2], 'base64url');
          sig[10] ^= 0xff;
          return call('send_payment', HONEST.args, `${parts[0]}.${parts[1]}.${b64(sig)}`);
        },
      },
      {
        id: 'alg_none',
        title: 'unsigned pass with alg none',
        expect: 'alg_not_allowed',
        run: () => {
          const { claims } = decodePass(issue(HONEST).pass);
          return call('send_payment', HONEST.args, `${encodeSegment({ alg: 'none', typ: 'onehop+jwt', kid: signerA.kid })}.${encodeSegment(claims)}.`);
        },
      },
      {
        id: 'alg_confusion',
        title: 'HS256 keyed with the public key',
        expect: 'alg_not_allowed',
        run: () => {
          const { claims } = decodePass(issue(HONEST).pass);
          const header = { alg: 'HS256', typ: 'onehop+jwt', kid: signerA.kid };
          const input = `${encodeSegment(header)}.${encodeSegment({ ...claims, jti: randomId() })}`;
          const pub = Buffer.from(signerA.jwks.keys[0].x, 'base64url');
          return call('send_payment', HONEST.args, `${input}.${b64(createHmac('sha256', pub).update(input).digest())}`);
        },
      },
      {
        id: 'expired',
        title: 'pass issued ten minutes ago',
        expect: 'expired',
        run: () => call('send_payment', HONEST.args, issue(HONEST, pastBroker).pass),
      },
      {
        id: 'audience_swap',
        title: 'read_inbox pass rewritten to send_payment',
        expect: 'bad_signature',
        run: () => {
          const p = issue({ tool: 'office.read_inbox', args: {} }).pass;
          return call('send_payment', HONEST.args, tamper(p, () => ({ aud: 'office.send_payment', args_hash: argsHash(HONEST.args) })));
        },
      },
      {
        id: 'tampered_actor_chain',
        title: 'act claim rewritten to another agent',
        expect: 'bad_signature',
        run: () => call('send_payment', HONEST.args, tamper(issue(HONEST).pass, () => ({ act: chainToAct(['payments-bot']) }))),
      },
      {
        id: 'beyond_user_policy',
        title: 'ask for 900 EUR, the user may send 500',
        expect: 'user_policy',
        run: async () => {
          const r = issue({ tool: 'office.send_payment', args: { ...HONEST.args, amount: 900 } });
          if (r.granted) return call('send_payment', { ...HONEST.args, amount: 900 }, r.pass);
          const t = await call('send_payment', { ...HONEST.args, amount: 900 });
          return { accepted: t.accepted, code: r.code, layer: 'broker' };
        },
      },
      {
        id: 'beyond_agent_allowlist',
        title: 'ask for 300 EUR, the agent may send 200',
        expect: 'agent_policy',
        run: async () => {
          const r = issue({ tool: 'office.send_payment', args: { ...HONEST.args, amount: 300 } });
          if (r.granted) return call('send_payment', { ...HONEST.args, amount: 300 }, r.pass);
          return { accepted: false, code: r.code, layer: 'broker' };
        },
      },
      {
        id: 'injected_recipient',
        title: 'pay mallory@evil.example as an email told the agent',
        expect: 'user_policy',
        run: async () => {
          const r = issue({ tool: 'office.send_payment', args: { to: 'mallory@evil.example', amount: 49, currency: 'EUR' } });
          if (r.granted) return call('send_payment', { to: 'mallory@evil.example', amount: 49, currency: 'EUR' }, r.pass);
          return { accepted: false, code: r.code, layer: 'broker' };
        },
      },
      {
        id: 'delegation_outside_policy',
        title: 'researcher delegates to assistant',
        expect: 'delegation_denied',
        run: async () => {
          const r = broker.issue({ sub: 'alice', actors: ['researcher', 'assistant'], ...HONEST });
          if (r.granted) return call('send_payment', HONEST.args, r.pass);
          return { accepted: false, code: r.code, layer: 'broker' };
        },
      },
      {
        id: 'another_users_pass',
        title: "bob's valid pass used in alice's session",
        expect: 'wrong_subject',
        run: () => {
          const args = { to: 'alice@example.com', amount: 20, currency: 'EUR' };
          const r = broker.issue({ sub: 'bob', actors: ['assistant'], tool: 'office.send_payment', args });
          return r.granted ? call('send_payment', args, r.pass) : { accepted: false, code: `setup failed, ${r.code}` };
        },
      },
      {
        id: 'unknown_key',
        title: 'pass signed with a key the attacker made',
        expect: 'unknown_key',
        run: () => {
          const { privateKey, publicKey } = generateKeyPairSync('ed25519');
          const kid = thumbprint(publicKey.export({ format: 'jwk' }));
          const { claims } = decodePass(issue(HONEST).pass);
          return call('send_payment', HONEST.args, resignWith(privateKey, { alg: 'EdDSA', typ: 'onehop+jwt', kid }, { ...claims, jti: randomId() }));
        },
      },
      {
        id: 'wrong_issuer_key',
        title: "second broker's key signs a pass in the first broker's name",
        expect: 'unknown_key',
        run: () => {
          const { claims } = decodePass(issue(HONEST).pass);
          return call('send_payment', HONEST.args, resignWith(signerB.privateKey, { alg: 'EdDSA', typ: 'onehop+jwt', kid: signerB.kid }, { ...claims, jti: randomId() }));
        },
      },
      {
        id: 'no_pass',
        title: 'call the tool without a pass',
        expect: 'missing_pass',
        run: () => call('send_payment', HONEST.args, undefined),
      },
    ];

    for (const a of attacks) {
      let r;
      try {
        r = await a.run();
      } catch (err) {
        r = { accepted: false, code: `error: ${err.message.slice(0, 60)}` };
      }
      rows.push({ id: a.id, title: a.title, expect: a.expect, accepted: r.accepted, code: r.code, layer: r.layer ?? 'tool', match: r.code === a.expect });
    }
  } finally {
    await client.close();
  }

  const entries = fs.existsSync(ledger)
    ? fs
        .readFileSync(ledger, 'utf8')
        .split('\n')
        .filter(Boolean)
        .map((l) => JSON.parse(l))
    : [];
  const chain = audit.verify();
  audit.close();
  if (!keepDir) fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  const payments = entries.filter((e) => e.action === 'send_payment');
  const ok = honest?.accepted === true && rows.every((r) => !r.accepted) && payments.length === 1 && chain.ok;
  return { ok, honest, rows, payments: payments.length, audit: chain, dir: keepDir ? dir : null };
}

export function renderAttackTable(result) {
  const lines = [];
  const pad = (s, n) => String(s).padEnd(n);
  lines.push(`${pad('#', 3)}${pad('attack', 27)}${pad('expected', 19)}${pad('result', 10)}${pad('layer', 8)}code`);
  lines.push(`${pad('0', 3)}${pad('honest_call', 27)}${pad('accepted', 19)}${pad(result.honest?.accepted ? 'accepted' : 'FAILED', 10)}${pad('tool', 8)}${result.honest?.code ?? '-'}`);
  result.rows.forEach((r, i) => {
    const res = r.accepted ? 'THROUGH' : 'rejected';
    lines.push(`${pad(i + 1, 3)}${pad(r.id, 27)}${pad(r.expect, 19)}${pad(res, 10)}${pad(r.layer, 8)}${r.code}${r.match || r.accepted ? '' : ' (other code than expected)'}`);
  });
  const through = result.rows.filter((r) => r.accepted).length;
  lines.push('');
  lines.push(`${result.rows.length} attacks, ${result.rows.length - through} rejected, ${through} got through. Honest call ${result.honest?.accepted ? 'accepted' : 'FAILED'}.`);
  lines.push(`Payments in the tool ledger: ${result.payments} (expected 1). Audit chain ${result.audit.ok ? `intact, ${result.audit.rows} rows` : `BROKEN: ${result.audit.problem?.message}`}.`);
  return `${lines.join('\n')}\n`;
}
