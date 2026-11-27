// `onehop mcp`, an MCP server for people and coding agents that write policies and run tool
// servers. It can check a policy and explain a decision, inspect a pass without burning it, and
// verify or read the audit log. It has no tool that issues a pass: an agent connected here must
// not be able to mint its own permission. Files are read only under the allowed roots.
import fs from 'node:fs';
import path from 'node:path';
import { loadPolicy, PolicyError } from '../policy/schema.js';
import { evaluate } from '../policy/evaluate.js';
import { createVerifier, VerifyError } from '../verify/verifier.js';
import { openAudit } from '../audit/log.js';
import { invalidRequest, negotiateVersion } from './jsonrpc.js';
import { VERSION } from '../version.js';

export const TOOLS = [
  {
    name: 'policy_check',
    description:
      'Validate a onehop policy file. If user, agents and tool are given, also explain the decision the broker would make for that request, without issuing a pass and without writing to an audit log.',
    inputSchema: {
      type: 'object',
      properties: {
        policy_path: { type: 'string', description: 'policy JSON file under an allowed root' },
        user: { type: 'string' },
        agents: { type: 'array', items: { type: 'string' }, description: 'actor chain, first agent first' },
        tool: { type: 'string', description: 'tool id, server.tool' },
        arguments: { type: 'object' },
      },
      required: ['policy_path'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'inspect_pass',
    description:
      'Decode a pass and check signature, issuer, expiry and actor chain against a JWKS file. The pass is not burned. If tool and arguments are given they are checked too. Never use this as the check in front of a tool.',
    inputSchema: {
      type: 'object',
      properties: {
        pass: { type: 'string' },
        jwks_path: { type: 'string', description: 'JWKS file under an allowed root' },
        tool: { type: 'string' },
        arguments: { type: 'object' },
      },
      required: ['pass', 'jwks_path'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'audit_verify',
    description: 'Recompute the hash chain of a onehop audit log and report the first broken row, if any.',
    inputSchema: {
      type: 'object',
      properties: { audit_path: { type: 'string' }, expect_head: { type: 'string', description: 'a head hash seen earlier' } },
      required: ['audit_path'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'audit_recent',
    description: 'List the newest decisions of a onehop audit log: outcome, code, user, actor chain, tool. Arguments are never stored, only their hash.',
    inputSchema: {
      type: 'object',
      properties: { audit_path: { type: 'string' }, limit: { type: 'integer', minimum: 1, maximum: 100 }, outcome: { type: 'string', enum: ['grant', 'deny'] } },
      required: ['audit_path'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true },
  },
];

class ToolError extends Error {}

export function allowedRoots(env, cwd) {
  const raw = env.ONEHOP_MCP_ROOTS;
  const list = raw ? raw.split(path.delimiter).filter(Boolean) : [cwd];
  return list.map((p) => {
    try {
      return fs.realpathSync(path.resolve(cwd, p));
    } catch {
      return path.resolve(cwd, p);
    }
  });
}

export function insideRoots(p, roots) {
  let real;
  try {
    real = fs.realpathSync(p);
  } catch {
    throw new ToolError(`file does not exist: ${path.basename(p)}`);
  }
  const ok = roots.some((r) => {
    const rel = path.relative(r, real);
    return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
  });
  if (!ok) throw new ToolError('path is outside the allowed roots (set ONEHOP_MCP_ROOTS)');
  return real;
}

const text = (t, structured) => ({ content: [{ type: 'text', text: t }], ...(structured ? { structuredContent: structured } : {}) });

export function createMcpHandler({ env = process.env, cwd = process.cwd() } = {}) {
  const roots = allowedRoots(env, cwd);
  const file = (p) => insideRoots(path.resolve(cwd, String(p ?? '')), roots);

  function call(name, args) {
    const tool = TOOLS.find((t) => t.name === name);
    if (!tool) throw new ToolError(`unknown tool ${String(name).slice(0, 60)}`);
    if (!args || typeof args !== 'object' || Array.isArray(args)) throw new ToolError('arguments must be an object');
    for (const k of Object.keys(args)) if (!(k in tool.inputSchema.properties)) throw new ToolError(`unknown argument "${k.slice(0, 40)}"`);
    for (const k of tool.inputSchema.required) if (args[k] === undefined) throw new ToolError(`missing argument "${k}"`);

    if (name === 'policy_check') {
      let policy;
      try {
        policy = loadPolicy(file(args.policy_path));
      } catch (err) {
        if (err instanceof PolicyError) return text(err.message, { valid: false, problems: err.problems });
        throw err;
      }
      const out = { valid: true, policy_hash: policy.hash, users: Object.keys(policy.users).length, agents: Object.keys(policy.agents).length };
      if (args.user !== undefined || args.tool !== undefined) {
        out.decision = evaluate(policy, { sub: args.user, actors: args.agents ?? [], tool: args.tool, args: args.arguments ?? {} });
      }
      return text(JSON.stringify(out, null, 2), out);
    }
    if (name === 'inspect_pass') {
      const v = createVerifier({ trust: [file(args.jwks_path)] });
      try {
        const r = v.inspect(args.pass, { audience: args.tool, args: args.arguments });
        return text(JSON.stringify({ valid: true, ...r }, null, 2), { valid: true, ...r });
      } catch (err) {
        if (err instanceof VerifyError) return text(`invalid pass: ${err.message}`, { valid: false, code: err.code });
        throw new ToolError(err.message);
      }
    }
    const audit = openAudit(file(args.audit_path));
    try {
      if (name === 'audit_verify') {
        const r = audit.verify({ expectHead: args.expect_head });
        return text(r.ok ? `audit chain intact, ${r.rows} rows, head ${r.head}` : `audit chain BROKEN at row ${r.problem.seq}: ${r.problem.message}`, r);
      }
      const rows = audit.list({ limit: args.limit ?? 20, outcome: args.outcome }).map((r) => ({ seq: r.seq, at: r.at, outcome: r.outcome, code: r.code, detail: r.detail, sub: r.sub, actors: r.actors, tool: r.tool, decision: r.id }));
      return text(JSON.stringify(rows, null, 2), { rows });
    } finally {
      audit.close();
    }
  }

  return async function handle(msg) {
    const bad = invalidRequest(msg);
    if (bad) return bad;
    const isNote = !('id' in msg);
    const reply = (result) => (isNote ? null : { jsonrpc: '2.0', id: msg.id, result });
    switch (msg.method) {
      case 'initialize':
        return reply({
          protocolVersion: negotiateVersion(msg.params?.protocolVersion),
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: 'onehop', version: VERSION },
          instructions: 'Check onehop policies, inspect passes and verify audit logs. This server cannot issue passes.',
        });
      case 'notifications/initialized':
      case 'notifications/cancelled':
        return null;
      case 'ping':
        return reply({});
      case 'tools/list':
        return reply({ tools: TOOLS });
      case 'tools/call':
        try {
          return reply(call(msg.params?.name, msg.params?.arguments ?? {}));
        } catch (err) {
          const message = err instanceof ToolError ? err.message : `failed: ${err.message.slice(0, 200)}`;
          return reply({ content: [{ type: 'text', text: message }], isError: true });
        }
      default:
        return isNote ? null : { jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'method not found' } };
    }
  };
}
