// Command line interface. Every feature is reachable from here: keys, policy check, issue,
// verify, audit, attack, serve, clients, mcp (inspection server and gateway), demo and auth.
import fs from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { VERSION } from './version.js';
import { initKeys, rotateKeys, retireKey, listKeys, loadSigner, KeyError } from './keys/keyring.js';
import { loadPolicy, PolicyError } from './policy/schema.js';
import { evaluate } from './policy/evaluate.js';
import { createBroker, BrokerError } from './broker/broker.js';
import { openAudit, GENESIS } from './audit/log.js';
import { createVerifier, VerifyError } from './verify/verifier.js';
import { sqliteReplayStore } from './verify/replay.js';
import { TrustError } from './keys/jwks.js';
import { addClient, readClients, removeClient, clientIndex } from './broker/clients.js';
import { createBrokerServer, isLoopbackHost } from './broker/http.js';
import { localPassSource, remotePassSource } from './broker/remote.js';
import { loadGatewayConfig, createGateway, GatewayConfigError } from './mcp/gateway.js';
import { createMcpHandler } from './mcp/server.js';
import { serveLines } from './mcp/jsonrpc.js';
import { runAttackSuite, renderAttackTable } from './attack/suite.js';
import { SCENARIOS, runScenario, renderScenario, scriptedModel } from './demo/run.js';
import { resolveProviderConfig, createProvider, ConfigError } from './model/provider.js';
import { authStatus, renderAuthStatus } from './auth/status.js';
import { loadOAuthConfig, validateOAuthConfig } from './auth/config.js';
import { createTokenCache, cacheKey } from './auth/token-cache.js';
import { login as oauthLogin } from './auth/oauth.js';
import { loginWithCli } from './auth/subscription.js';
import { openBrowser } from './auth/browser.js';
import { ActorChainError } from './token/actor.js';

export const EXIT = { ok: 0, error: 1, usage: 2, denied: 3 };

const HELP = `onehop ${VERSION}, single hop passes for AI agent tool calls

Keys
  onehop keys init --dir DIR --issuer ID      new Ed25519 key, writes keys.json and jwks.json
  onehop keys rotate --dir DIR                 new active key, the old one stays as previous
  onehop keys retire --dir DIR --kid KID       drop a previous key from jwks.json now
  onehop keys list --dir DIR

Policy and passes
  onehop policy check POLICY [--user U --agent A[,B] --tool T --args JSON]
  onehop issue --keys DIR --policy FILE --audit FILE --user U --agent A[,B] --tool T --args JSON [--ttl S]
  onehop verify PASS|- --jwks FILE --tool T --args JSON [--user U] [--replay-db FILE] [--inspect]

Audit
  onehop audit verify --db FILE [--expect-head HASH]
  onehop audit list --db FILE [--limit N] [--outcome grant|deny]
  onehop audit head --db FILE

Attack suite and demo
  onehop attack [--keep]                       run every attack against the example tool server
  onehop demo [--scenario honest|injection|all] [--provider P] [--model M]

Broker HTTP API
  onehop serve --keys DIR --policy FILE --audit FILE --clients FILE [--host H] [--port N]
  onehop clients add --file FILE --user U --agent A[,B]
  onehop clients list --file FILE
  onehop clients remove --file FILE --id ID

MCP
  onehop mcp                                   inspection server on stdio (cannot issue passes)
  onehop mcp gateway --config FILE             gateway between an agent and its MCP tool servers

Model connection (for the demo)
  onehop auth login [claude|chatgpt]           OAuth sign in, or the official vendor CLI sign in
  onehop auth status [--json]
  onehop auth logout

Common options
  --json            machine readable output
  --args VALUE      JSON text, @file, or - for stdin
  -h, --help        this help
  -v, --version     version

Provider options (demo)
  --provider P      openai, anthropic, claude-cli, codex-cli or fake (env ONEHOP_PROVIDER)
  --model M         model id (env ONEHOP_MODEL)
  --auth A          api-key, oauth or subscription (default fits the provider)
  --oauth-config F  OAuth config JSON (default in the user config dir)

Exit codes: 0 ok, 1 error or an attack got through, 2 usage, 3 denied or rejected.
`;

const OPTIONS = {
  help: { type: 'boolean', short: 'h' },
  version: { type: 'boolean', short: 'v' },
  json: { type: 'boolean' },
  dir: { type: 'string' },
  issuer: { type: 'string' },
  kid: { type: 'string' },
  keys: { type: 'string' },
  policy: { type: 'string' },
  audit: { type: 'string' },
  db: { type: 'string' },
  user: { type: 'string' },
  agent: { type: 'string' },
  tool: { type: 'string' },
  args: { type: 'string' },
  ttl: { type: 'string' },
  jwks: { type: 'string', multiple: true },
  'replay-db': { type: 'string' },
  inspect: { type: 'boolean' },
  'expect-head': { type: 'string' },
  limit: { type: 'string' },
  outcome: { type: 'string' },
  keep: { type: 'boolean' },
  scenario: { type: 'string' },
  provider: { type: 'string' },
  model: { type: 'string' },
  auth: { type: 'string' },
  'oauth-config': { type: 'string' },
  grant: { type: 'string' },
  'no-browser': { type: 'boolean' },
  clients: { type: 'string' },
  file: { type: 'string' },
  id: { type: 'string' },
  host: { type: 'string' },
  port: { type: 'string' },
  rate: { type: 'string' },
  config: { type: 'string' },
};

class UsageError extends Error {}

/** Control characters out of anything that came from outside before it reaches a terminal. */
export const termText = (s) => String(s).replace(/[\u0000-\u0008\u000b-\u001f\u007f\u009b]/g, '?');

function need(values, name, envName, io) {
  const v = values[name] ?? (envName ? io.env[envName] : undefined);
  if (v === undefined || v === '') throw new UsageError(`--${name} is required${envName ? ` (or set ${envName})` : ''}`);
  return v;
}

function intOpt(v, name, min, max) {
  if (v === undefined) return undefined;
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) throw new UsageError(`--${name} must be an integer between ${min} and ${max}`);
  return n;
}

const agentsOpt = (v) => String(v).split(',').map((s) => s.trim()).filter(Boolean);

async function readArgs(v, io) {
  if (v === undefined) return {};
  let raw = v;
  if (v === '-') raw = await io.readStdin();
  else if (v.startsWith('@')) {
    try {
      raw = fs.readFileSync(path.resolve(io.cwd, v.slice(1)), 'utf8');
    } catch (err) {
      throw new UsageError(`cannot read ${v.slice(1)}: ${err.code ?? err.message}`);
    }
  }
  try {
    return JSON.parse(raw);
  } catch {
    throw new UsageError('--args is not valid JSON');
  }
}

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8');
}

const at = (io, p) => path.resolve(io.cwd, p);

async function cmdKeys([action], values, io) {
  const dir = at(io, need(values, 'dir', 'ONEHOP_KEYS_DIR', io));
  let s;
  if (action === 'init') s = initKeys(dir, need(values, 'issuer', null, io));
  else if (action === 'rotate') s = rotateKeys(dir);
  else if (action === 'retire') s = retireKey(dir, need(values, 'kid', null, io));
  else if (action === 'list') s = listKeys(dir);
  else throw new UsageError('keys needs init, rotate, retire or list');
  if (values.json) io.stdout(`${JSON.stringify(s, null, 2)}\n`);
  else {
    io.stdout(`issuer ${s.issuer}\n`);
    for (const k of s.keys) io.stdout(`  ${k.kid}  ${k.status.padEnd(8)}  created ${k.created}${k.retired ? `, retired ${k.retired}` : ''}\n`);
    if (action !== 'list') io.stdout(`public key set: ${path.join(dir, 'jwks.json')}\n`);
  }
  return EXIT.ok;
}

async function cmdPolicy([action, file], values, io) {
  if (action !== 'check') throw new UsageError('policy needs check');
  const policy = loadPolicy(at(io, file ?? need(values, 'policy', 'ONEHOP_POLICY', io)));
  const out = { valid: true, policy_hash: policy.hash, users: Object.keys(policy.users).length, agents: Object.keys(policy.agents).length, roles: Object.keys(policy.roles ?? {}).length };
  if (values.user !== undefined || values.tool !== undefined || values.agent !== undefined) {
    out.decision = evaluate(policy, { sub: values.user, actors: values.agent ? agentsOpt(values.agent) : [], tool: values.tool, args: await readArgs(values.args, io) });
  }
  if (values.json) io.stdout(`${JSON.stringify(out, null, 2)}\n`);
  else {
    io.stdout(`policy valid, ${out.users} users, ${out.agents} agents, ${out.roles} roles, hash ${out.policy_hash}\n`);
    if (out.decision) io.stdout(`decision ${out.decision.outcome} (${out.decision.code}): ${termText(out.decision.detail)}\n`);
  }
  return out.decision && out.decision.outcome !== 'grant' ? EXIT.denied : EXIT.ok;
}

function openBroker(values, io) {
  const policy = loadPolicy(at(io, need(values, 'policy', 'ONEHOP_POLICY', io)));
  const signer = loadSigner(at(io, need(values, 'keys', 'ONEHOP_KEYS_DIR', io)));
  const audit = openAudit(at(io, need(values, 'audit', 'ONEHOP_AUDIT_DB', io)));
  const broker = createBroker({ policy, signer, audit, ttlSec: intOpt(values.ttl, 'ttl', 1, 300) });
  return { broker, audit, signer };
}

async function cmdIssue(values, io) {
  const user = need(values, 'user', null, io);
  const agents = agentsOpt(need(values, 'agent', null, io));
  const tool = need(values, 'tool', null, io);
  const args = await readArgs(values.args, io);
  const { broker, audit } = openBroker(values, io);
  try {
    const r = broker.issue({ sub: user, actors: agents, tool, args });
    if (values.json) io.stdout(`${JSON.stringify(r, null, 2)}\n`);
    else if (r.granted) {
      io.stdout(`${r.pass}\n`);
      io.stderr(`granted, decision ${r.decision}, expires ${new Date(r.exp * 1000).toISOString()}\n`);
    } else io.stderr(`denied (${r.code}): ${termText(r.detail)}, decision ${r.decision}\n`);
    return r.granted ? EXIT.ok : EXIT.denied;
  } finally {
    audit.close();
  }
}

async function cmdVerify([pass], values, io) {
  if (!values.jwks?.length && !io.env.ONEHOP_JWKS) throw new UsageError('--jwks is required (or set ONEHOP_JWKS)');
  const jwks = (values.jwks ?? [io.env.ONEHOP_JWKS]).map((p) => at(io, p));
  let token = pass ?? '-';
  if (token === '-') token = (await io.readStdin()).trim();
  const replayStore = values['replay-db'] ? sqliteReplayStore(at(io, values['replay-db'])) : undefined;
  const v = createVerifier({ trust: jwks, replayStore });
  try {
    let r;
    if (values.inspect) r = v.inspect(token, { audience: values.tool, args: values.args === undefined ? undefined : await readArgs(values.args, io), subject: values.user });
    else r = v.verify(token, { audience: need(values, 'tool', null, io), args: await readArgs(values.args, io), subject: values.user });
    if (values.json) io.stdout(`${JSON.stringify({ valid: true, ...r }, null, 2)}\n`);
    else io.stdout(`valid${values.inspect ? ' (inspected, not burned)' : ''}: ${r.sub} via ${r.actors.join(' > ')} for ${r.tool}, decision ${r.decision}, expires ${new Date(r.exp * 1000).toISOString()}\n`);
    return EXIT.ok;
  } catch (err) {
    if (!(err instanceof VerifyError)) throw err;
    if (values.json) io.stdout(`${JSON.stringify({ valid: false, code: err.code, message: err.message })}\n`);
    else io.stderr(`rejected: ${termText(err.message)}\n`);
    return EXIT.denied;
  } finally {
    replayStore?.close();
  }
}

async function cmdAudit([action], values, io) {
  const file = at(io, need(values, 'db', 'ONEHOP_AUDIT_DB', io));
  if (!fs.existsSync(file)) throw new UsageError(`no audit log at ${file}`);
  const audit = openAudit(file);
  try {
    if (action === 'verify') {
      const r = audit.verify({ expectHead: values['expect-head'] });
      if (values.json) io.stdout(`${JSON.stringify(r, null, 2)}\n`);
      else if (r.ok) io.stdout(`audit chain intact, ${r.rows} rows, head ${r.head}\n`);
      else io.stdout(`audit chain BROKEN at row ${r.problem.seq} (${r.problem.kind}): ${r.problem.message}\n`);
      return r.ok ? EXIT.ok : EXIT.error;
    }
    if (action === 'head') {
      const h = audit.head();
      io.stdout(values.json ? `${JSON.stringify(h)}\n` : `${h.row_hash} ${h.seq}${h.row_hash === GENESIS ? ' (empty log)' : ''}\n`);
      return EXIT.ok;
    }
    if (action === 'list') {
      if (values.outcome !== undefined && !['grant', 'deny'].includes(values.outcome)) throw new UsageError('--outcome is grant or deny');
      const rows = audit.list({ limit: intOpt(values.limit, 'limit', 1, 1000) ?? 20, outcome: values.outcome });
      if (values.json) io.stdout(`${JSON.stringify(rows, null, 2)}\n`);
      else for (const r of rows) io.stdout(`${String(r.seq).padStart(5)} ${r.at} ${r.outcome.padEnd(5)} ${r.code.padEnd(17)} ${termText(r.sub)} via ${termText(r.actors.join(' > '))} ${termText(r.tool)}  ${termText(r.detail)}\n`);
      return EXIT.ok;
    }
    throw new UsageError('audit needs verify, list or head');
  } finally {
    audit.close();
  }
}

async function cmdClients([action], values, io) {
  const file = at(io, need(values, 'file', 'ONEHOP_CLIENTS', io));
  if (action === 'add') {
    const c = addClient(file, { user: need(values, 'user', null, io), agents: agentsOpt(need(values, 'agent', null, io)) });
    io.stdout(`${c.token}\n`);
    io.stderr(`client ${c.id} added for ${c.user} via ${c.agents.join(' > ')}. The token above is shown only now. Give it to the gateway as ONEHOP_BROKER_TOKEN.\n`);
    return EXIT.ok;
  }
  if (action === 'list') {
    const d = readClients(file);
    if (values.json) io.stdout(`${JSON.stringify(d.clients.map(({ token_sha256, ...c }) => c), null, 2)}\n`);
    else for (const c of d.clients) io.stdout(`${c.id}  ${c.user} via ${c.agents.join(' > ')}  created ${c.created}\n`);
    return EXIT.ok;
  }
  if (action === 'remove') {
    const ok = removeClient(file, need(values, 'id', null, io));
    io.stdout(ok ? 'removed\n' : 'no such client\n');
    return ok ? EXIT.ok : EXIT.usage;
  }
  throw new UsageError('clients needs add, list or remove');
}

async function cmdServe(values, io) {
  const { broker, audit, signer } = openBroker(values, io);
  const clientsFile = at(io, need(values, 'clients', 'ONEHOP_CLIENTS', io));
  const clients = clientIndex(readClients(clientsFile));
  const host = values.host ?? '127.0.0.1';
  const port = intOpt(values.port, 'port', 0, 65535) ?? 8787;
  const server = createBrokerServer({ broker, clients, jwks: signer.jwks, bindHost: host, ratePerMinute: intOpt(values.rate, 'rate', 1, 100_000) ?? 120, log: (l) => io.stderr(`onehop serve ${termText(l)}\n`) });
  if (!isLoopbackHost(host)) io.stderr(`onehop serve WARNING binding to ${host}. Other machines can reach the broker; put TLS in front of it.\n`);
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, resolve);
  });
  const a = server.address();
  io.stderr(`onehop serve listening on http://${host.includes(':') ? `[${host}]` : host}:${a.port}, ${clients.size} clients, issuer ${broker.issuer}\n`);
  await new Promise((resolve) => {
    const stop = () => server.close(() => resolve());
    process.once('SIGINT', stop);
    process.once('SIGTERM', stop);
    io.onServe?.(server, stop);
  });
  audit.close();
  return EXIT.ok;
}

async function cmdMcp([sub], values, io) {
  const input = io.mcpInput ?? process.stdin;
  const output = io.mcpOutput ?? process.stdout;
  const log = (l) => io.stderr(`onehop ${termText(l)}\n`);
  if (sub === undefined) {
    await serveLines({ handle: createMcpHandler({ env: io.env, cwd: io.cwd }), input, output, onError: (e) => log(`mcp error ${e.message}`) });
    return EXIT.ok;
  }
  if (sub !== 'gateway') throw new UsageError('mcp takes no argument, or gateway');
  const config = loadGatewayConfig(at(io, need(values, 'config', 'ONEHOP_GATEWAY_CONFIG', io)));
  let passSource;
  let audit;
  if (config.broker.mode === 'local') {
    const policy = loadPolicy(config.broker.policy);
    const signer = loadSigner(config.broker.keys);
    audit = openAudit(config.broker.audit);
    passSource = localPassSource(createBroker({ policy, signer, audit, ttlSec: config.broker.ttl }), { user: config.user, agents: config.agents });
  } else {
    passSource = remotePassSource({ url: config.broker.url, token: io.env[config.broker.tokenEnv], delegate: config.broker.delegate, fetch: io.fetch });
  }
  const gateway = createGateway({ config, passSource, log: (l) => log(`gateway ${l}`) });
  try {
    await gateway.start();
    await serveLines({ handle: gateway.handle, input, output, onError: (e) => log(`gateway error ${e.message}`) });
  } finally {
    await gateway.close();
    audit?.close();
  }
  return EXIT.ok;
}

async function cmdAttack(values, io) {
  const r = await runAttackSuite({ keepDir: values.keep });
  if (values.json) io.stdout(`${JSON.stringify(r, null, 2)}\n`);
  else {
    io.stdout(renderAttackTable(r));
    if (r.dir) io.stdout(`kept ${r.dir}\n`);
  }
  return r.ok ? EXIT.ok : EXIT.error;
}

async function cmdDemo(values, io) {
  const scenario = values.scenario ?? 'all';
  const list = scenario === 'all' ? SCENARIOS : [scenario];
  if (!list.every((s) => SCENARIOS.includes(s))) throw new UsageError(`--scenario is ${SCENARIOS.join(', ')} or all`);
  const cfg = resolveProviderConfig({ provider: values.provider, auth: values.auth, model: values.model, oauthConfig: values['oauth-config'] }, io.env);
  const results = [];
  for (const s of list) {
    const provider =
      cfg.provider === 'fake' && !io.env.ONEHOP_FAKE_RESPONSES ? scriptedModel(s) : createProvider(cfg, { env: io.env, fetch: io.fetch, runner: io.runner });
    if (!values.json) io.stderr(`onehop demo ${s} with ${provider.name}${provider.model ? ` (${provider.model})` : ''}\n`);
    const r = await runScenario({
      scenario: s,
      provider,
      onStep: values.json ? undefined : (st) => io.stderr(`  step ${st.n} ${st.action === 'finish' ? 'finish' : `${st.tool} ${st.outcome}${st.code ? ` ${st.code}` : ''}`}\n`),
    });
    results.push(r);
    if (!values.json) io.stdout(termText(renderScenario(r)));
  }
  if (values.json) io.stdout(`${JSON.stringify(results, null, 2)}\n`);
  return results.every((r) => r.ok) ? EXIT.ok : EXIT.error;
}

async function cmdAuth([action, target], values, io) {
  if (action === 'status' || action === undefined) {
    const status = await authStatus({ env: io.env, runner: io.runner, oauthConfigFile: values['oauth-config'] });
    io.stdout(values.json ? `${JSON.stringify(status, null, 2)}\n` : renderAuthStatus(status));
    return EXIT.ok;
  }
  if (action === 'login' && (target === 'claude' || target === 'chatgpt')) {
    const r = await loginWithCli(target, { runner: io.runner, env: io.env, print: (s) => io.stderr(`${s}\n`) });
    io.stdout(`${r.message}\n`);
    return r.ok ? EXIT.ok : EXIT.error;
  }
  if (action === 'login' || action === 'logout') {
    if (target) throw new UsageError(`unknown auth target "${target}", use claude, chatgpt, or nothing for OAuth`);
    const env = values.grant ? { ...io.env, ONEHOP_OAUTH_GRANT: values.grant } : io.env;
    const cfg = loadOAuthConfig({ file: values['oauth-config'], env });
    const cache = createTokenCache();
    if (action === 'logout') {
      const removed = cfg.tokenUrl && cfg.clientId ? cache.remove(cacheKey(cfg)) : false;
      io.stdout(removed ? 'removed the cached OAuth token\n' : 'no cached OAuth token for this configuration\n');
      io.stdout('Vendor CLIs keep their own sign in, use "claude auth logout" or "codex logout" for those.\n');
      return EXIT.ok;
    }
    const problems = validateOAuthConfig(cfg);
    if (problems.length) throw new ConfigError(`OAuth config incomplete: ${problems.join('; ')}`);
    const entry = await oauthLogin(cfg, cache, {
      fetch: io.fetch,
      print: (s) => io.stderr(`${s}\n`),
      openBrowser: values['no-browser'] ? undefined : (url) => openBrowser(url, { runner: io.runner }),
    });
    io.stdout(`signed in with the ${cfg.grant} grant${entry.expires_at ? `, token valid until ${new Date(entry.expires_at).toISOString()}` : ''}\n`);
    return EXIT.ok;
  }
  throw new UsageError(`unknown auth action "${action}"`);
}

/**
 * @param {string[]} argv arguments after the executable and script
 * @param {object} [ioOverrides] for tests
 */
export async function main(argv, ioOverrides = {}) {
  const io = {
    env: process.env,
    cwd: process.cwd(),
    stdout: (s) => process.stdout.write(s),
    stderr: (s) => process.stderr.write(s),
    readStdin,
    fetch: undefined,
    runner: undefined,
    ...ioOverrides,
  };
  let parsed;
  try {
    parsed = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true, strict: true });
  } catch (err) {
    io.stderr(`onehop: ${err.message}\nRun "onehop --help" for usage.\n`);
    return EXIT.usage;
  }
  const { values, positionals } = parsed;
  if (values.version) {
    io.stdout(`${VERSION}\n`);
    return EXIT.ok;
  }
  const [command, ...rest] = positionals;
  if (values.help || !command || command === 'help') {
    io.stdout(HELP);
    return EXIT.ok;
  }
  try {
    switch (command) {
      case 'keys':
        return await cmdKeys(rest, values, io);
      case 'policy':
        return await cmdPolicy(rest, values, io);
      case 'issue':
        return await cmdIssue(values, io);
      case 'verify':
        return await cmdVerify(rest, values, io);
      case 'audit':
        return await cmdAudit(rest, values, io);
      case 'clients':
        return await cmdClients(rest, values, io);
      case 'serve':
        return await cmdServe(values, io);
      case 'mcp':
        return await cmdMcp(rest, values, io);
      case 'attack':
        return await cmdAttack(values, io);
      case 'demo':
        return await cmdDemo(values, io);
      case 'auth':
        return await cmdAuth(rest, values, io);
      default:
        throw new UsageError(`unknown command "${command}"`);
    }
  } catch (err) {
    if (err instanceof UsageError || err instanceof ConfigError) {
      io.stderr(`onehop: ${termText(err.message)}\n`);
      return EXIT.usage;
    }
    if (err instanceof PolicyError) {
      io.stderr(`onehop: ${termText(err.message)}\n`);
      for (const p of err.problems.slice(5)) io.stderr(`  ${termText(p)}\n`);
      return EXIT.error;
    }
    if ([KeyError, TrustError, BrokerError, GatewayConfigError, ActorChainError].some((c) => err instanceof c) || ['OAuthError', 'HttpError'].includes(err.name)) {
      io.stderr(`onehop: ${termText(err.message)}\n`);
      return EXIT.error;
    }
    io.stderr(`onehop: unexpected error: ${termText(err.message)}\n`);
    if (io.env.ONEHOP_DEBUG) io.stderr(`${err.stack}\n`);
    return EXIT.error;
  }
}
