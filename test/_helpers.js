// Shared test helpers. No network anywhere in the test suite, only loopback servers started by
// the tests themselves.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { initKeys, loadSigner } from '../src/keys/keyring.js';
import { validatePolicy } from '../src/policy/schema.js';
import { openAudit } from '../src/audit/log.js';
import { createBroker } from '../src/broker/broker.js';
import { createVerifier } from '../src/verify/verifier.js';
import { EXAMPLE_POLICY } from '../src/demo/policy.js';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const BIN = path.join(ROOT, 'bin', 'onehop.js');
export const TOOL_SERVER = path.join(ROOT, 'examples', 'tool-server.js');

export function tmpDir(prefix = 'onehop-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

export function rmDir(dir) {
  try {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  } catch {
    // A leftover temp dir must not fail a test.
  }
}

export const PAY = { to: 'bob@example.com', amount: 120, currency: 'EUR', memo: 'invoice 2026-118' };

/**
 * A complete world in a temp dir: keys, the example policy, an audit log, a broker and a
 * verifier. `now` is shared, so tests can move the clock.
 */
export function world({ policy = EXAMPLE_POLICY, issuer = 'onehop:test', clock } = {}) {
  const dir = tmpDir();
  const keys = path.join(dir, 'keys');
  initKeys(keys, issuer);
  const signer = loadSigner(keys);
  const p = validatePolicy(structuredClone(policy));
  const audit = openAudit(path.join(dir, 'audit.sqlite'));
  const time = clock ?? { t: Date.now() };
  const now = () => time.t;
  const broker = createBroker({ policy: p, signer, audit, now });
  const verifier = createVerifier({ trust: [path.join(keys, 'jwks.json')], now });
  return {
    dir,
    keys,
    jwks: path.join(keys, 'jwks.json'),
    signer,
    policy: p,
    audit,
    broker,
    verifier,
    time,
    now,
    issue: (req) => broker.issue({ sub: 'alice', actors: ['assistant'], tool: 'office.send_payment', args: PAY, ...req }),
    close() {
      audit.close();
      rmDir(dir);
    },
  };
}

/** Hex of a string, so test vectors with escapes survive any editor. */
export const hex = (s) => Buffer.from(s, 'utf8').toString('hex');
