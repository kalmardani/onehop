// The MCP gateway. It is an MCP server toward the agent and an MCP client toward one or more
// downstream tool servers, each started as a child process on stdio.
//
// For every tools/call it asks the broker for a pass for (user, agent chain, tool, arguments).
// On a deny the downstream server is never called and the agent gets the reason. On a grant the
// call goes downstream unchanged, with the pass in params._meta["onehop/pass"]. The pass never
// appears in anything the agent receives. The user and the agents come from the gateway config,
// never from the agent.
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { canonicalize } from '../canonical.js';
import { isPrincipal, parseToolId, SERVER_RE } from '../ids.js';
import { checkChain } from '../token/actor.js';
import { PASS_META_KEY } from '../verify/mcp.js';
import { scrubbedEnv } from '../proc.js';
import { connectMcp, invalidRequest, negotiateVersion, spawnStdioClient } from './jsonrpc.js';
import { VERSION } from '../version.js';

export class GatewayConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = 'GatewayConfigError';
  }
}

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

function closed(obj, keys, where) {
  for (const k of Object.keys(obj)) if (!keys.includes(k)) throw new GatewayConfigError(`${where} has an unknown key "${k.slice(0, 40)}"`);
}

/**
 * Read and check a gateway config. Relative paths resolve against the config file's folder.
 * `"command": "node"` means the Node.js that runs onehop, so PATH does not matter.
 */
export function loadGatewayConfig(file) {
  let raw;
  try {
    raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (err) {
    throw new GatewayConfigError(`cannot read gateway config ${file}: ${err.code ?? err.message}`);
  }
  return checkGatewayConfig(raw, path.dirname(path.resolve(file)));
}

export function checkGatewayConfig(raw, baseDir) {
  if (!isObj(raw)) throw new GatewayConfigError('gateway config must be a JSON object');
  closed(raw, ['user', 'agents', 'broker', 'servers'], 'gateway config');
  const b = raw.broker;
  if (!isObj(b)) throw new GatewayConfigError('gateway config needs a broker object');
  const at = (p) => path.resolve(baseDir, p);
  let broker;
  if (b.mode === 'local') {
    closed(b, ['mode', 'keys', 'policy', 'audit', 'ttl'], 'broker');
    for (const k of ['keys', 'policy', 'audit']) if (typeof b[k] !== 'string') throw new GatewayConfigError(`broker.${k} must be a path`);
    if (!isPrincipal(raw.user)) throw new GatewayConfigError('a local broker needs user, the person the agent works for');
    checkChain(raw.agents, raw.user);
    broker = { mode: 'local', keys: at(b.keys), policy: at(b.policy), audit: at(b.audit), ttl: b.ttl };
  } else if (b.mode === 'remote') {
    closed(b, ['mode', 'url', 'token_env', 'delegate'], 'broker');
    if (typeof b.url !== 'string') throw new GatewayConfigError('broker.url is required for a remote broker');
    if (raw.user !== undefined && !isPrincipal(raw.user)) throw new GatewayConfigError('user is malformed');
    if (b.delegate !== undefined) checkChain(b.delegate);
    broker = { mode: 'remote', url: b.url, tokenEnv: b.token_env ?? 'ONEHOP_BROKER_TOKEN', delegate: b.delegate ?? [] };
  } else throw new GatewayConfigError('broker.mode must be local or remote');

  if (!isObj(raw.servers) || Object.keys(raw.servers).length === 0) throw new GatewayConfigError('servers must name at least one downstream server');
  const servers = {};
  for (const [name, s] of Object.entries(raw.servers)) {
    if (!SERVER_RE.test(name)) throw new GatewayConfigError(`server name "${name.slice(0, 40)}" must be lower case letters, digits, _ or -, starting with a letter`);
    if (!isObj(s)) throw new GatewayConfigError(`servers.${name} must be an object`);
    closed(s, ['command', 'args', 'env', 'cwd', 'tools_sha256'], `servers.${name}`);
    if (typeof s.command !== 'string' || !s.command) throw new GatewayConfigError(`servers.${name}.command is required`);
    if (s.args !== undefined && (!Array.isArray(s.args) || !s.args.every((a) => typeof a === 'string'))) throw new GatewayConfigError(`servers.${name}.args must be an array of strings`);
    if (s.env !== undefined && (!isObj(s.env) || !Object.values(s.env).every((v) => typeof v === 'string'))) throw new GatewayConfigError(`servers.${name}.env must map names to strings`);
    if (s.tools_sha256 !== undefined && !/^[0-9a-f]{64}$/.test(s.tools_sha256)) throw new GatewayConfigError(`servers.${name}.tools_sha256 must be 64 hex characters`);
    servers[name] = {
      command: s.command === 'node' ? process.execPath : s.command,
      args: s.args ?? [],
      env: s.env ?? {},
      cwd: s.cwd ? at(s.cwd) : baseDir,
      pin: s.tools_sha256 ?? null,
    };
  }
  return { user: raw.user ?? null, agents: raw.agents ?? null, broker, servers };
}

/** Fingerprint of a server's tool list, for pinning against a changed tool description. */
export function toolsFingerprint(tools) {
  const shape = [...tools]
    .map((t) => ({ name: String(t.name), description: String(t.description ?? ''), inputSchema: t.inputSchema ?? null }))
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  return createHash('sha256').update(canonicalize(shape, { maxBytes: 4 * 1024 * 1024 }), 'utf8').digest('hex');
}

const text = (t, isError = false) => ({ content: [{ type: 'text', text: t }], ...(isError ? { isError: true } : {}) });

/**
 * @param {{config: object, passSource: {requestPass: Function}, log?: (l: string) => void, spawnImpl?: Function, callTimeoutMs?: number}} opts
 */
export function createGateway({ config, passSource, log = () => {}, spawnImpl, callTimeoutMs = 60_000 }) {
  const downstream = new Map();
  const tools = [];
  const stats = { calls: 0, granted: 0, denied: 0, lastPassMs: null };

  async function start() {
    for (const [name, s] of Object.entries(config.servers)) {
      const env = scrubbedEnv(process.env, { ...s.env, ...(config.user ? { ONEHOP_EXPECT_SUB: config.user } : {}) });
      const client = spawnStdioClient({ command: s.command, args: s.args, cwd: s.cwd, env, timeoutMs: callTimeoutMs, onStderr: (l) => log(`[${name}] ${l}`), spawnImpl });
      downstream.set(name, client);
      let listed;
      try {
        listed = await connectMcp(client, { clientName: 'onehop-gateway', version: VERSION });
      } catch (err) {
        await close();
        throw new Error(`downstream server ${name} did not start: ${err.message}`);
      }
      const fp = toolsFingerprint(listed.tools);
      if (s.pin && s.pin !== fp) {
        await close();
        throw new Error(`downstream server ${name} changed its tool list (fingerprint ${fp.slice(0, 12)}, pinned ${s.pin.slice(0, 12)}). Review it, then update tools_sha256`);
      }
      for (const t of listed.tools) {
        const id = `${name}.${t.name}`;
        if (!parseToolId(id)) {
          log(`skipping ${name} tool with an unusable name`);
          continue;
        }
        tools.push({ ...t, name: id });
      }
      log(`connected ${name}, ${listed.tools.length} tools, fingerprint ${fp}`);
    }
  }

  async function callTool(params) {
    const name = params?.name;
    const parsed = parseToolId(name);
    if (!parsed || !downstream.has(parsed.server) || !tools.some((t) => t.name === name)) return text(`unknown tool ${String(name).slice(0, 80)}`, true);
    const args = params.arguments === undefined ? {} : params.arguments;
    stats.calls++;
    const t0 = performance.now();
    let r;
    try {
      r = await passSource.requestPass({ tool: name, args });
    } catch (err) {
      r = { granted: false, code: 'broker_unreachable', detail: err.message.slice(0, 200), decision: null };
    }
    stats.lastPassMs = performance.now() - t0;
    if (!r.granted) {
      stats.denied++;
      log(`deny ${name} ${r.code}${r.decision ? ` ${r.decision}` : ''}`);
      return { ...text(`onehop denied this call (${r.code}): ${r.detail}`, true), structuredContent: { denied: r.code, reason: r.detail, decision: r.decision } };
    }
    stats.granted++;
    log(`grant ${name} ${r.decision}`);
    const result = await downstream.get(parsed.server).request('tools/call', { name: parsed.tool, arguments: args, _meta: { [PASS_META_KEY]: r.pass } });
    const out = { content: Array.isArray(result?.content) ? result.content : [] };
    if (result?.isError) out.isError = true;
    if (result?.structuredContent !== undefined) out.structuredContent = result.structuredContent;
    return out;
  }

  async function handle(msg) {
    const bad = invalidRequest(msg);
    if (bad) return bad;
    const isNote = !('id' in msg);
    const reply = (result) => (isNote ? null : { jsonrpc: '2.0', id: msg.id, result });
    switch (msg.method) {
      case 'initialize':
        return reply({
          protocolVersion: negotiateVersion(msg.params?.protocolVersion),
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: 'onehop-gateway', version: VERSION },
          instructions: 'Every tool call goes through onehop. A call the user policy or the agent allowlist does not allow is refused with a reason.',
        });
      case 'notifications/initialized':
      case 'notifications/cancelled':
        return null;
      case 'ping':
        return reply({});
      case 'tools/list':
        return reply({ tools });
      case 'tools/call':
        try {
          return reply(await callTool(msg.params));
        } catch (err) {
          log(`downstream error ${err.message}`);
          return reply(text(`the tool server failed: ${err.message.slice(0, 200)}`, true));
        }
      default:
        return isNote ? null : { jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'method not found' } };
    }
  }

  async function close() {
    await Promise.all([...downstream.values()].map((c) => c.close().catch(() => {})));
  }

  return { start, handle, close, tools, stats, callTool };
}
