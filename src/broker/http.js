// HTTP API of the broker.
//
//   GET  /healthz     liveness
//   GET  /v1/jwks     the public key set, for tool servers
//   POST /v1/passes   {tool, args, delegate?, ttl?} with Authorization: Bearer <client token>
//
// The client token decides the user and the agent chain. The body can only extend the chain
// with `delegate`, and the policy decides whether that delegation is allowed. Requests that
// carry an Origin header are refused (no browser should talk to the broker), and on a loopback
// address the Host header must name the loopback address, which stops DNS rebinding.
import http from 'node:http';
import { hashToken, looksLikeToken } from './clients.js';
import { sendProblem } from '../verify/middleware.js';

const MAX_BODY = 64 * 1024;
const BODY_KEYS = ['tool', 'args', 'delegate', 'ttl'];

export function isLoopbackHost(h) {
  return h === '127.0.0.1' || h === 'localhost' || h === '::1' || h === '[::1]';
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        // Stop buffering but keep reading, so the client gets the 413 instead of a reset.
        req.removeAllListeners('data');
        req.resume();
        reject(Object.assign(new Error('body too large'), { status: 413 }));
        return;
      }
      chunks.push(c);
    });
    req.on('error', reject);
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
  });
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', 'content-length': Buffer.byteLength(body) });
  res.end(body);
}

/**
 * @param {{broker: object, clients: Map, jwks: object, bindHost: string, ratePerMinute?: number, log?: (line: string) => void, now?: () => number}} opts
 */
export function createBrokerServer({ broker, clients, jwks, bindHost, ratePerMinute = 120, log = () => {}, now = Date.now }) {
  const windows = new Map();
  const checkHost = isLoopbackHost(bindHost);

  function rateOk(id) {
    const t = now();
    const w = windows.get(id);
    if (!w || t - w.start >= 60_000) {
      windows.set(id, { start: t, n: 1 });
      return true;
    }
    w.n++;
    return w.n <= ratePerMinute;
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://broker.invalid');
    const done = (status, extra = '') => log(`${req.method} ${url.pathname} ${status}${extra}`);
    try {
      if (req.headers.origin !== undefined) {
        sendProblem(res, 403, 'origin_refused', 'browser requests are not accepted');
        return done(403);
      }
      if (checkHost) {
        const port = server.address()?.port;
        const host = String(req.headers.host ?? '');
        const ok = [`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`].includes(host);
        if (!ok) {
          sendProblem(res, 421, 'bad_host', 'the Host header does not name this loopback server');
          return done(421);
        }
      }
      if (req.method === 'GET' && url.pathname === '/healthz') {
        sendJson(res, 200, { ok: true, issuer: broker.issuer, kid: broker.kid });
        return done(200);
      }
      if (req.method === 'GET' && url.pathname === '/v1/jwks') {
        sendJson(res, 200, jwks);
        return done(200);
      }
      if (url.pathname !== '/v1/passes') {
        sendProblem(res, 404, 'not_found', 'no such endpoint');
        return done(404);
      }
      if (req.method !== 'POST') {
        sendProblem(res, 405, 'method_not_allowed', 'use POST');
        return done(405);
      }
      const auth = String(req.headers.authorization ?? '');
      const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
      const client = looksLikeToken(token) ? clients.get(hashToken(token)) : undefined;
      if (!client) {
        res.setHeader('www-authenticate', 'Bearer');
        sendProblem(res, 401, 'unauthenticated', 'a valid broker client token is required');
        return done(401);
      }
      if (!rateOk(client.id)) {
        res.setHeader('retry-after', '60');
        sendProblem(res, 429, 'rate_limited', `more than ${ratePerMinute} requests in a minute`);
        return done(429, ` client=${client.id}`);
      }
      if (!/^application\/json\b/i.test(String(req.headers['content-type'] ?? ''))) {
        sendProblem(res, 415, 'bad_body', 'send application/json');
        return done(415);
      }
      let body;
      try {
        body = JSON.parse(await readBody(req));
      } catch (err) {
        const status = err.status ?? 400;
        sendProblem(res, status, 'bad_body', status === 413 ? 'body is larger than 64 KB' : 'body is not JSON');
        return done(status);
      }
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        sendProblem(res, 400, 'bad_body', 'body must be a JSON object');
        return done(400);
      }
      const unknown = Object.keys(body).filter((k) => !BODY_KEYS.includes(k));
      if (unknown.length) {
        sendProblem(res, 400, 'bad_body', `unknown member ${unknown[0].slice(0, 30)}. Identity comes from the client token`);
        return done(400);
      }
      if (body.delegate !== undefined && !Array.isArray(body.delegate)) {
        sendProblem(res, 400, 'bad_body', 'delegate must be an array of agent ids');
        return done(400);
      }
      let r;
      try {
        r = broker.issue({ sub: client.user, actors: [...client.agents, ...(body.delegate ?? [])], tool: body.tool, args: body.args, ttlSec: body.ttl });
      } catch (err) {
        if (err.name === 'BrokerError') {
          sendProblem(res, 400, 'bad_body', err.message);
          return done(400);
        }
        throw err;
      }
      if (!r.granted) {
        const payload = JSON.stringify({ type: 'about:blank', title: 'Denied by policy', status: 403, code: r.code, detail: r.detail, decision: r.decision });
        res.writeHead(403, { 'content-type': 'application/problem+json', 'cache-control': 'no-store' });
        res.end(payload);
        return done(403, ` client=${client.id} decision=${r.decision} ${r.code}`);
      }
      sendJson(res, 200, { granted: true, pass: r.pass, decision: r.decision, exp: r.exp });
      return done(200, ` client=${client.id} decision=${r.decision}`);
    } catch (err) {
      log(`error ${err.message}`);
      if (!res.headersSent) sendProblem(res, 500, 'internal', 'the broker failed, no pass was issued');
      else res.destroy();
      return done(500);
    }
  });
  server.requestTimeout = 10_000;
  server.headersTimeout = 10_000;
  return server;
}
