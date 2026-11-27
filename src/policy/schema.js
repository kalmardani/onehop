// The policy file, checked against a closed schema. An unknown key anywhere is an error, so a
// typo such as "maxx" cannot silently remove a limit.
//
// {
//   "version": 1,
//   "description": "optional text",
//   "roles":  { "<role>":  { "tools": ToolRules } },
//   "users":  { "<user>":  { "roles": ["<role>"], "tools": ToolRules } },
//   "agents": { "<agent>": { "tools": ToolRules, "delegate_to": ["<agent>"] } }
// }
// ToolRules  { "<server>.<tool>": true | { "<argument>": Constraint } }
// Constraint { type, required, enum, const, min, max, maxLength, prefix, pathPrefix }
import fs from 'node:fs';
import path from 'node:path';
import { isPrincipal, isRole, isToolId } from '../ids.js';
import { canonicalSha256Hex } from '../canonical.js';

export const ARG_NAME_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/;
const TYPES = ['string', 'integer', 'number', 'boolean'];
const CONSTRAINT_KEYS = ['type', 'required', 'enum', 'const', 'min', 'max', 'maxLength', 'prefix', 'pathPrefix'];

export class PolicyError extends Error {
  constructor(problems) {
    super(`policy is invalid: ${problems.slice(0, 5).join('; ')}${problems.length > 5 ? `; and ${problems.length - 5} more` : ''}`);
    this.name = 'PolicyError';
    this.problems = problems;
  }
}

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const isScalar = (v) => typeof v === 'string' || typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v));

function closed(obj, allowed, where, problems) {
  for (const k of Object.keys(obj)) if (!allowed.includes(k)) problems.push(`${where} has an unknown key "${k.slice(0, 40)}"`);
}

/** Normalise a path prefix: absolute, forward slashes, no dot segments, no trailing slash. */
export function normalisePrefix(p) {
  if (typeof p !== 'string' || !p.startsWith('/') || p.includes('\\') || p.includes('\0')) return null;
  const n = path.posix.normalize(p);
  if (n !== p.replace(/\/+$/, '') && n !== p) return null;
  return n === '/' ? '/' : n.replace(/\/+$/, '');
}

function checkConstraint(c, where, problems) {
  if (!isObj(c)) {
    problems.push(`${where} must be an object`);
    return;
  }
  closed(c, CONSTRAINT_KEYS, where, problems);
  if (c.type !== undefined && !TYPES.includes(c.type)) problems.push(`${where}.type must be one of ${TYPES.join(', ')}`);
  if (c.required !== undefined && typeof c.required !== 'boolean') problems.push(`${where}.required must be true or false`);
  if (c.enum !== undefined && (!Array.isArray(c.enum) || c.enum.length === 0 || !c.enum.every(isScalar))) {
    problems.push(`${where}.enum must be a non empty array of strings, numbers or booleans`);
  }
  if (c.const !== undefined && !isScalar(c.const)) problems.push(`${where}.const must be a string, number or boolean`);
  for (const k of ['min', 'max']) {
    if (c[k] !== undefined && (typeof c[k] !== 'number' || !Number.isFinite(c[k]))) problems.push(`${where}.${k} must be a finite number`);
  }
  if (typeof c.min === 'number' && typeof c.max === 'number' && c.min > c.max) problems.push(`${where}.min is above max`);
  if (c.maxLength !== undefined && (!Number.isInteger(c.maxLength) || c.maxLength < 0)) problems.push(`${where}.maxLength must be an integer of 0 or more`);
  if (c.prefix !== undefined && typeof c.prefix !== 'string') problems.push(`${where}.prefix must be a string`);
  if (c.pathPrefix !== undefined) {
    if (!Array.isArray(c.pathPrefix) || c.pathPrefix.length === 0) problems.push(`${where}.pathPrefix must be a non empty array`);
    else for (const p of c.pathPrefix) if (normalisePrefix(p) === null) problems.push(`${where}.pathPrefix entries must be absolute paths without dot segments or backslashes`);
  }
  const numeric = c.min !== undefined || c.max !== undefined;
  const textual = c.maxLength !== undefined || c.prefix !== undefined || c.pathPrefix !== undefined;
  if (numeric && textual) problems.push(`${where} mixes number and string limits`);
  if (numeric && c.type !== undefined && c.type !== 'integer' && c.type !== 'number') problems.push(`${where} has min or max on a non number type`);
  if (textual && c.type !== undefined && c.type !== 'string') problems.push(`${where} has string limits on a non string type`);
}

function checkToolRules(rules, where, problems) {
  if (!isObj(rules)) {
    problems.push(`${where} must be an object of tool ids`);
    return;
  }
  for (const [tool, rule] of Object.entries(rules)) {
    const w = `${where}["${tool.slice(0, 60)}"]`;
    if (!isToolId(tool)) problems.push(`${w} is not a tool id of the form server.tool`);
    if (rule === true) continue;
    if (!isObj(rule)) {
      problems.push(`${w} must be true or an object of argument constraints`);
      continue;
    }
    for (const [arg, c] of Object.entries(rule)) {
      if (!ARG_NAME_RE.test(arg)) problems.push(`${w} has an invalid argument name "${arg.slice(0, 40)}"`);
      checkConstraint(c, `${w}.${arg.slice(0, 40)}`, problems);
    }
  }
}

/**
 * Validate a parsed policy. Returns it with `hash` (SHA-256 of the canonical form) attached as a
 * non enumerable property, or throws PolicyError listing every problem.
 */
export function validatePolicy(p) {
  const problems = [];
  if (!isObj(p)) throw new PolicyError(['the policy must be a JSON object']);
  closed(p, ['version', 'description', 'roles', 'users', 'agents'], 'policy', problems);
  if (p.version !== 1) problems.push('policy.version must be 1');
  if (p.description !== undefined && typeof p.description !== 'string') problems.push('policy.description must be a string');
  const roles = p.roles ?? {};
  if (!isObj(roles)) problems.push('policy.roles must be an object');
  if (!isObj(p.users)) problems.push('policy.users must be an object');
  if (!isObj(p.agents)) problems.push('policy.agents must be an object');
  if (!isObj(roles) || !isObj(p.users) || !isObj(p.agents)) throw new PolicyError(problems);

  for (const [name, role] of Object.entries(roles)) {
    const w = `roles["${name.slice(0, 40)}"]`;
    if (!isRole(name)) problems.push(`${w} is not a valid role name`);
    if (!isObj(role)) {
      problems.push(`${w} must be an object`);
      continue;
    }
    closed(role, ['tools'], w, problems);
    checkToolRules(role.tools ?? {}, `${w}.tools`, problems);
  }
  for (const [name, user] of Object.entries(p.users)) {
    const w = `users["${name.slice(0, 40)}"]`;
    if (!isPrincipal(name)) problems.push(`${w} is not a valid user id`);
    if (name in p.agents) problems.push(`${w} is also an agent. Users and agents need different ids`);
    if (!isObj(user)) {
      problems.push(`${w} must be an object`);
      continue;
    }
    closed(user, ['roles', 'tools'], w, problems);
    if (user.roles !== undefined) {
      if (!Array.isArray(user.roles)) problems.push(`${w}.roles must be an array`);
      else for (const r of user.roles) if (typeof r !== 'string' || !(r in roles)) problems.push(`${w}.roles names an unknown role "${String(r).slice(0, 40)}"`);
    }
    if (user.tools !== undefined) checkToolRules(user.tools, `${w}.tools`, problems);
  }
  for (const [name, agent] of Object.entries(p.agents)) {
    const w = `agents["${name.slice(0, 40)}"]`;
    if (!isPrincipal(name)) problems.push(`${w} is not a valid agent id`);
    if (!isObj(agent)) {
      problems.push(`${w} must be an object`);
      continue;
    }
    closed(agent, ['tools', 'delegate_to'], w, problems);
    if (agent.tools === undefined) problems.push(`${w}.tools is required, an agent has an allowlist`);
    else checkToolRules(agent.tools, `${w}.tools`, problems);
    if (agent.delegate_to !== undefined) {
      if (!Array.isArray(agent.delegate_to)) problems.push(`${w}.delegate_to must be an array`);
      else
        for (const d of agent.delegate_to) {
          if (typeof d !== 'string' || !(d in p.agents)) problems.push(`${w}.delegate_to names an unknown agent "${String(d).slice(0, 40)}"`);
          else if (d === name) problems.push(`${w}.delegate_to names the agent itself`);
        }
    }
  }
  if (problems.length) throw new PolicyError(problems);
  Object.defineProperty(p, 'hash', { value: canonicalSha256Hex(p), enumerable: false });
  return p;
}

export function loadPolicy(file) {
  let data;
  try {
    data = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (err) {
    throw new PolicyError([`cannot read ${file}: ${err.code ?? err.message}`]);
  }
  return validatePolicy(data);
}
