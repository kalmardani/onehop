// Clients of the broker HTTP API. A client token stands for one user and one agent chain, so a
// caller can never pick the user in the request body. Only the SHA-256 of the token is stored.
// The token itself is shown once, when it is created. Prefix `ohc_` so secret scanners find it.
import fs from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { isPrincipal, randomId } from '../ids.js';
import { checkChain } from '../token/actor.js';
import { writeFileAtomic } from '../keys/keyring.js';

export const TOKEN_PREFIX = 'ohc_';
const TOKEN_RE = /^ohc_[A-Za-z0-9_-]{43}$/;

export const hashToken = (t) => createHash('sha256').update(String(t), 'utf8').digest('hex');

export function readClients(file) {
  if (!fs.existsSync(file)) return { version: 1, clients: [] };
  let data;
  try {
    data = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (err) {
    throw new Error(`cannot read ${file}: ${err.message}`);
  }
  if (!data || data.version !== 1 || !Array.isArray(data.clients)) throw new Error(`${file} is not a onehop clients file`);
  for (const c of data.clients) {
    if (typeof c.id !== 'string' || !/^[0-9a-f]{64}$/.test(c.token_sha256 ?? '') || !isPrincipal(c.user)) throw new Error(`${file} has a malformed client entry`);
    checkChain(c.agents, c.user);
  }
  return data;
}

function write(file, data) {
  writeFileAtomic(file, `${JSON.stringify(data, null, 2)}\n`, 0o600);
}

export function addClient(file, { user, agents, now = Date.now() }) {
  if (!isPrincipal(user)) throw new Error('user id is malformed');
  checkChain(agents, user);
  const data = readClients(file);
  const token = `${TOKEN_PREFIX}${randomBytes(32).toString('base64url')}`;
  const id = randomId('cl_').slice(0, 15);
  data.clients.push({ id, token_sha256: hashToken(token), user, agents, created: new Date(now).toISOString() });
  write(file, data);
  return { id, token, user, agents };
}

export function removeClient(file, id) {
  const data = readClients(file);
  const before = data.clients.length;
  data.clients = data.clients.filter((c) => c.id !== id);
  if (data.clients.length === before) return false;
  write(file, data);
  return true;
}

/** Map of token hash to client, for the server. */
export function clientIndex(data) {
  const m = new Map();
  for (const c of data.clients) m.set(c.token_sha256, { id: c.id, user: c.user, agents: [...c.agents] });
  return m;
}

export const looksLikeToken = (t) => typeof t === 'string' && TOKEN_RE.test(t);
