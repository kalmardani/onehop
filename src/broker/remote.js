// Pass sources for the gateway. Both return the same shape, so the gateway does not care whether
// the broker runs in its own process or behind the HTTP API.
//   {granted: true, pass, decision, exp} or {granted: false, code, detail, decision}
import { fetchWithRetry, readCapped } from '../http.js';

/** The broker runs inside this process. User and agents are fixed when the source is made. */
export function localPassSource(broker, { user, agents }) {
  return {
    kind: 'local',
    async requestPass({ tool, args }) {
      return broker.issue({ sub: user, actors: agents, tool, args });
    },
  };
}

/**
 * The broker runs elsewhere. The client token names the user and agents; this side only sends
 * the tool and the arguments, plus any extra delegation the gateway config asks for.
 */
export function remotePassSource({ url, token, delegate, fetch, timeoutMs = 10_000 }) {
  const base = new URL(url);
  const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(base.hostname);
  if (base.protocol !== 'https:' && !(base.protocol === 'http:' && loopback)) throw new Error('the broker URL must use https unless it is on a loopback address');
  if (!token) throw new Error('the remote broker needs a client token (ONEHOP_BROKER_TOKEN)');
  const endpoint = new URL('/v1/passes', base).toString();
  return {
    kind: 'remote',
    async requestPass({ tool, args }) {
      const body = { tool, args };
      if (delegate?.length) body.delegate = delegate;
      // No retries: every attempt is a decision in the audit log, and a lost answer is a deny.
      const res = await fetchWithRetry(
        endpoint,
        { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}`, 'user-agent': 'onehop' }, body: JSON.stringify(body) },
        { fetch, timeoutMs, retries: 0 },
      );
      const { text } = await readCapped(res, 64 * 1024);
      let data = null;
      try {
        data = JSON.parse(text);
      } catch {
        // handled below
      }
      if (res.status === 200 && data?.granted === true && typeof data.pass === 'string') return { granted: true, pass: data.pass, decision: data.decision, exp: data.exp };
      if (res.status === 403 && data?.code) return { granted: false, code: String(data.code), detail: String(data.detail ?? ''), decision: data.decision ?? null };
      return { granted: false, code: 'broker_error', detail: `broker answered HTTP ${res.status}${data?.code ? ` (${String(data.code).slice(0, 40)})` : ''}`, decision: null };
    },
  };
}
