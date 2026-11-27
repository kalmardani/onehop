// Identifier rules shared by the policy, the broker, the token and the verifier. One place, so
// a user id that the policy accepts is also one the verifier accepts.
import { randomBytes } from 'node:crypto';

// Users and agents. Letters, digits and a few separators, no spaces, no control characters.
export const PRINCIPAL_RE = /^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,127}$/;
// A downstream server name as the gateway knows it. No dot, because the dot separates it from
// the tool name in a tool id.
export const SERVER_RE = /^[a-z][a-z0-9_-]{0,47}$/;
// A tool name inside one server, as MCP allows it.
export const TOOL_NAME_RE = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/;
// A role name in the policy.
export const ROLE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
// An issuer id. A URL or a short name.
export const ISSUER_RE = /^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$/;

export const isPrincipal = (s) => typeof s === 'string' && PRINCIPAL_RE.test(s);
export const isRole = (s) => typeof s === 'string' && ROLE_RE.test(s);
export const isIssuer = (s) => typeof s === 'string' && ISSUER_RE.test(s);

/** A tool id is `<server>.<tool>`. Returns {server, tool} or null. */
export function parseToolId(id) {
  if (typeof id !== 'string' || id.length > 180) return null;
  const dot = id.indexOf('.');
  if (dot < 1) return null;
  const server = id.slice(0, dot);
  const tool = id.slice(dot + 1);
  if (!SERVER_RE.test(server) || !TOOL_NAME_RE.test(tool)) return null;
  return { server, tool };
}

export const isToolId = (id) => parseToolId(id) !== null;

export function toolId(server, tool) {
  const id = `${server}.${tool}`;
  if (!isToolId(id)) throw new Error(`invalid tool id ${JSON.stringify(id).slice(0, 80)}`);
  return id;
}

export const b64url = (buf) => Buffer.from(buf).toString('base64url');

/** 128 bit random id with a short prefix, for decision ids and pass ids. */
export function randomId(prefix = '') {
  return `${prefix}${b64url(randomBytes(16))}`;
}
