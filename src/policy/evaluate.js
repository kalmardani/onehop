// Policy decisions. Pure functions, no I/O. The order of the checks is the decision table in
// DEVELOPER.md, and the first failing condition gives the deny code.
//
// A principal (the user, or one agent) allows a call when at least one of its rule sources
// allows it. For the user the sources are its own tools and each of its roles. For an agent the
// source is its own allowlist. The call is granted only when the user and every agent in the
// chain allow it, so an agent can never do more than the user, and a delegated agent can never
// do more than the agent that delegated to it.
import path from 'node:path';
import { isPrincipal, isToolId } from '../ids.js';
import { normalisePrefix } from './schema.js';

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

function typeOk(type, v) {
  switch (type) {
    case 'string':
      return typeof v === 'string';
    case 'integer':
      return Number.isInteger(v);
    case 'number':
      return typeof v === 'number' && Number.isFinite(v);
    case 'boolean':
      return typeof v === 'boolean';
    default:
      return true;
  }
}

/** Check one value against one constraint. Returns null or a reason without the value itself. */
export function checkValue(c, v, name) {
  if (c.type !== undefined && !typeOk(c.type, v)) return `${name} must be of type ${c.type}`;
  if (c.const !== undefined && v !== c.const) return `${name} must equal the fixed value`;
  if (c.enum !== undefined && !c.enum.some((e) => e === v)) return `${name} is not in the allowed list`;
  if (c.min !== undefined || c.max !== undefined) {
    if (typeof v !== 'number' || !Number.isFinite(v)) return `${name} must be a number`;
    if (c.min !== undefined && v < c.min) return `${name} is below the minimum ${c.min}`;
    if (c.max !== undefined && v > c.max) return `${name} is above the maximum ${c.max}`;
  }
  if (c.maxLength !== undefined || c.prefix !== undefined || c.pathPrefix !== undefined) {
    if (typeof v !== 'string') return `${name} must be a string`;
    if (c.maxLength !== undefined && [...v].length > c.maxLength) return `${name} is longer than ${c.maxLength} characters`;
    if (c.prefix !== undefined && !v.startsWith(c.prefix)) return `${name} does not start with the allowed prefix`;
    if (c.pathPrefix !== undefined) {
      if (v.includes('\\') || v.includes('\0') || !v.startsWith('/') || path.posix.normalize(v) !== v) {
        return `${name} is not a clean absolute path`;
      }
      const ok = c.pathPrefix.some((raw) => {
        const p = normalisePrefix(raw);
        return p === '/' || v === p || v.startsWith(`${p}/`);
      });
      if (!ok) return `${name} is outside the allowed paths`;
    }
  }
  return null;
}

/** One rule source for one tool. Returns {ok} or {ok:false, why}. */
export function ruleAllows(rule, args) {
  if (rule === true) return { ok: true };
  for (const name of Object.keys(args)) {
    if (!Object.hasOwn(rule, name)) return { ok: false, why: `argument ${name.slice(0, 64)} is not allowed` };
  }
  for (const [name, c] of Object.entries(rule)) {
    if (!Object.hasOwn(args, name)) {
      if (c.required) return { ok: false, why: `argument ${name} is required` };
      continue;
    }
    const why = checkValue(c, args[name], name);
    if (why) return { ok: false, why };
  }
  return { ok: true };
}

/**
 * @param {Array<{label: string, tools: object|undefined}>} sources
 * @returns {{ok: true, via: string} | {ok: false, why: string}}
 */
function anySourceAllows(sources, tool, args) {
  let firstWhy = null;
  for (const s of sources) {
    const rule = s.tools && Object.hasOwn(s.tools, tool) ? s.tools[tool] : undefined;
    if (rule === undefined) continue;
    const r = ruleAllows(rule, args);
    if (r.ok) return { ok: true, via: s.label };
    firstWhy ??= `${s.label}: ${r.why}`;
  }
  return { ok: false, why: firstWhy ?? 'tool is not granted' };
}

export function userSources(policy, user) {
  const u = policy.users[user];
  const sources = [{ label: `user ${user}`, tools: u.tools }];
  for (const r of u.roles ?? []) sources.push({ label: `role ${r}`, tools: policy.roles?.[r]?.tools });
  return sources;
}

const deny = (code, detail) => ({ outcome: 'deny', code, detail });

/**
 * Decide one request.
 * @param {object} policy validated policy
 * @param {{sub: string, actors: string[], tool: string, args: object}} req
 * @returns {{outcome: 'grant'|'deny', code: string, detail: string}}
 */
export function evaluate(policy, { sub, actors, tool, args }) {
  // C1, the broker has already canonicalised; this guards direct callers.
  if (!isObj(args)) return deny('bad_args', 'arguments must be a JSON object');
  // C2
  if (!isPrincipal(sub) || !Object.hasOwn(policy.users, sub)) return deny('unknown_user', 'user is not in the policy');
  // C3
  if (!Array.isArray(actors) || actors.length === 0) return deny('unknown_agent', 'no agent named');
  const seen = new Set();
  for (const a of actors) {
    if (!isPrincipal(a) || !Object.hasOwn(policy.agents, a)) return deny('unknown_agent', `agent ${String(a).slice(0, 64)} is not in the policy`);
    if (seen.has(a)) return deny('unknown_agent', `agent ${a} appears twice in the chain`);
    seen.add(a);
  }
  // C4
  for (let i = 0; i + 1 < actors.length; i++) {
    const from = actors[i];
    const to = actors[i + 1];
    if (!(policy.agents[from].delegate_to ?? []).includes(to)) return deny('delegation_denied', `agent ${from} may not delegate to ${to}`);
  }
  // C5
  if (!isToolId(tool)) return deny('bad_tool', 'tool id is not of the form server.tool');
  // C6
  const u = anySourceAllows(userSources(policy, sub), tool, args);
  if (!u.ok) return deny('user_policy', u.why);
  // C7
  for (const a of actors) {
    const r = anySourceAllows([{ label: `agent ${a}`, tools: policy.agents[a].tools }], tool, args);
    if (!r.ok) return deny('agent_policy', r.why);
  }
  // R8
  return { outcome: 'grant', code: 'granted', detail: `allowed by ${u.via} and ${actors.length === 1 ? `agent ${actors[0]}` : `agents ${actors.join(', ')}`}` };
}
