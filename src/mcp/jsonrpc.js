// JSON-RPC 2.0 over stdio, one message per line, as MCP's stdio transport defines it. A small
// server loop and a small client for a child process. No dependencies.
import readline from 'node:readline';
import { spawnPiped, killTree } from '../proc.js';

export const PROTOCOL_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
export const MAX_LINE = 4 * 1024 * 1024;

export class RpcError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'RpcError';
    this.code = code;
  }
}

/**
 * Serve `handle(msg) => response | null` on a readable and a writable stream until input ends.
 * Messages are handled one after another, in order.
 */
export function serveLines({ handle, input = process.stdin, output = process.stdout, onError = () => {} }) {
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  let chain = Promise.resolve();
  const write = (obj) => output.write(`${JSON.stringify(obj)}\n`);
  rl.on('line', (line) => {
    if (!line.trim()) return;
    chain = chain.then(async () => {
      if (line.length > MAX_LINE) {
        write({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'message too large' } });
        return;
      }
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        write({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } });
        return;
      }
      try {
        const res = await handle(msg);
        if (res) write(res);
      } catch (err) {
        onError(err);
        if (msg && typeof msg === 'object' && 'id' in msg) write({ jsonrpc: '2.0', id: msg.id, error: { code: -32603, message: 'internal error' } });
      }
    });
  });
  return new Promise((resolve) => rl.on('close', () => chain.then(resolve)));
}

/** Shape check shared by every handler. Returns an error response or null. */
export function invalidRequest(msg) {
  if (!msg || typeof msg !== 'object' || Array.isArray(msg) || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    return { jsonrpc: '2.0', id: msg?.id ?? null, error: { code: -32600, message: 'invalid request' } };
  }
  return null;
}

export function negotiateVersion(asked) {
  return PROTOCOL_VERSIONS.includes(asked) ? asked : PROTOCOL_VERSIONS[0];
}

/**
 * Client for an MCP server that runs as a child process on stdio.
 * @param {{command: string, args?: string[], cwd?: string, env?: object, timeoutMs?: number, onStderr?: (line: string) => void, spawnImpl?: Function}} opts
 */
export function spawnStdioClient({ command, args = [], cwd, env, timeoutMs = 30_000, onStderr = () => {}, spawnImpl }) {
  const child = spawnPiped(command, args, { cwd, env, spawnImpl });
  const pending = new Map();
  let nextId = 1;
  let closed = false;
  let exitInfo = null;

  const failAll = (err) => {
    for (const p of pending.values()) {
      clearTimeout(p.timer);
      p.reject(err);
    }
    pending.clear();
  };

  const out = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  out.on('line', (line) => {
    if (!line.trim()) return;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      onStderr(`unparsable line from server: ${line.slice(0, 120)}`);
      return;
    }
    if (!msg || typeof msg !== 'object' || !('id' in msg)) return; // notifications from the server are ignored
    const p = pending.get(msg.id);
    if (!p) return;
    pending.delete(msg.id);
    clearTimeout(p.timer);
    if (msg.error) p.reject(new RpcError(msg.error.code ?? -32603, String(msg.error.message ?? 'error').slice(0, 300)));
    else p.resolve(msg.result);
  });
  const errLines = readline.createInterface({ input: child.stderr, crlfDelay: Infinity });
  errLines.on('line', (l) => onStderr(l));
  child.on('error', (err) => {
    closed = true;
    failAll(new Error(`could not start ${command}: ${err.code ?? err.message}`));
  });
  child.on('exit', (code, signal) => {
    closed = true;
    exitInfo = { code, signal };
    failAll(new Error(`server process exited (${signal ?? code})`));
  });
  child.stdin.on('error', () => {});

  function request(method, params) {
    if (closed) return Promise.reject(new Error(`server process is not running${exitInfo ? ` (exited ${exitInfo.signal ?? exitInfo.code})` : ''}`));
    const id = nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`${method} got no answer within ${timeoutMs} ms`));
      }, timeoutMs);
      pending.set(id, { resolve, reject, timer });
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });
  }

  function notify(method, params) {
    if (!closed) child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method, params })}\n`);
  }

  async function close() {
    if (closed) return;
    const exited = new Promise((r) => child.once('exit', r));
    child.stdin.end();
    const t = setTimeout(() => killTree(child), 2000);
    await exited;
    clearTimeout(t);
  }

  return { request, notify, close, child, get closed() { return closed; } };
}

/** initialize plus notifications/initialized, then tools/list. */
export async function connectMcp(client, { clientName = 'onehop', version = '0.1.0' } = {}) {
  const init = await client.request('initialize', { protocolVersion: PROTOCOL_VERSIONS[0], capabilities: {}, clientInfo: { name: clientName, version } });
  client.notify('notifications/initialized', {});
  const list = await client.request('tools/list', {});
  if (!Array.isArray(list?.tools)) throw new Error('server returned no tools array');
  return { init, tools: list.tools };
}
