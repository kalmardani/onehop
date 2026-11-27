// Where the pass travels on MCP. The gateway puts it into the `_meta` object of the tools/call
// request, under the key below, and leaves `arguments` untouched. The tool hashes the
// arguments it received and compares. `_meta` is the protocol's own place for metadata, so the
// tool's input schema does not change and the model never sees the pass.
import { isToolId } from '../ids.js';
import { VerifyError } from './verifier.js';

export const PASS_META_KEY = 'onehop/pass';

export function passFromParams(params) {
  const meta = params && typeof params === 'object' ? params._meta : undefined;
  if (!meta || typeof meta !== 'object' || Array.isArray(meta)) return undefined;
  const v = meta[PASS_META_KEY];
  return typeof v === 'string' ? v : v === undefined ? undefined : '';
}

/**
 * Check the pass of one tools/call request before the tool acts.
 * @param {{verify: Function}} verifier
 * @param {{server: string, subject?: string}} where the server name this tool server runs as, and the session user if known
 * @param {{name: string, arguments?: object, _meta?: object}} params
 */
export function verifyToolCall(verifier, { server, subject }, params) {
  const audience = `${server}.${params?.name}`;
  if (!isToolId(audience)) throw new VerifyError('wrong_audience', 'the tool name is not valid');
  return verifier.verify(passFromParams(params), {
    audience,
    args: params?.arguments,
    subject,
  });
}
