// HTTP middleware for a tool server that takes tool calls as JSON POST requests. The pass comes
// in the `Onehop-Pass` header, the request body is the arguments object. The middleware reads
// the body itself (with a size cap), so the bytes it hashes are the bytes the handler gets.
// It works with plain node:http and with frameworks that use (req, res, next).
import { VerifyError } from './verifier.js';

export const PASS_HEADER = 'onehop-pass';

class BodyError extends Error {}

function readJson(req, maxBytes) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > maxBytes) {
        // Stop buffering but keep reading, so the client gets the 413 instead of a reset.
        req.removeAllListeners('data');
        req.resume();
        reject(new BodyError(`request body is larger than ${maxBytes} bytes`));
        return;
      }
      chunks.push(c);
    });
    req.on('error', reject);
    req.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8');
      try {
        resolve(text.trim() === '' ? {} : JSON.parse(text));
      } catch {
        reject(new BodyError('request body is not JSON'));
      }
    });
  });
}

/** RFC 9457 problem details, with the onehop rejection code as an extension member. */
export function sendProblem(res, status, code, detail) {
  const body = JSON.stringify({ type: 'about:blank', title: status === 401 ? 'Pass rejected' : 'Bad request', status, code, detail });
  res.writeHead(status, { 'content-type': 'application/problem+json', 'cache-control': 'no-store', 'content-length': Buffer.byteLength(body) });
  res.end(body);
}

/**
 * @param {{verify: Function}} verifier
 * @param {{audience: (req) => string, subject?: (req) => string|undefined, maxBodyBytes?: number}} opts
 * @returns {(req, res, next: (err?: Error) => void) => Promise<void>}
 */
export function onehopMiddleware(verifier, { audience, subject, maxBodyBytes = 64 * 1024 }) {
  if (typeof audience !== 'function') throw new Error('onehopMiddleware needs an audience function that maps a request to a tool id');
  return async function onehop(req, res, next) {
    let args;
    try {
      if (req.method !== 'POST') {
        sendProblem(res, 405, 'method_not_allowed', 'tool calls are POST requests');
        return;
      }
      args = await readJson(req, maxBodyBytes);
    } catch (err) {
      if (err instanceof BodyError) {
        sendProblem(res, err.message.includes('larger') ? 413 : 400, 'bad_body', err.message);
        return;
      }
      next(err);
      return;
    }
    let claims;
    try {
      const raw = req.headers[PASS_HEADER];
      claims = verifier.verify(Array.isArray(raw) ? '' : raw, { audience: audience(req), args, subject: subject ? subject(req) : undefined });
    } catch (err) {
      if (err instanceof VerifyError) {
        sendProblem(res, 401, err.code, err.message);
        return;
      }
      next(err);
      return;
    }
    req.onehop = claims;
    req.body = args;
    next();
  };
}
