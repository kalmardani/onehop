// Subscription adapter through the official `claude` CLI. The CLI runs with no tools, no MCP
// servers, no saved session and no slash commands, in an empty temp directory, with the prompt
// on stdin and the system prompt in a file. onehop never touches the CLI's stored credentials.
import fs from 'node:fs';
import path from 'node:path';
import { defaultRunner } from '../proc.js';
import { makeWorkDir, removeWorkDir } from './workdir.js';
import { claudeBin, cliEnv, INSTALL_HINT } from '../auth/subscription.js';

const TRANSIENT = /overloaded|rate.?limit|\b429\b|\b5\d\d\b|timed? ?out|ECONNRESET|network/i;

export function claudeArgs({ systemFile, model, budget }) {
  const args = ['-p', '--output-format', 'json', '--strict-mcp-config', '--permission-mode', 'dontAsk', '--no-session-persistence', '--disable-slash-commands'];
  if (systemFile) args.push('--system-prompt-file', systemFile);
  if (model) {
    if (!/^[\w.:@/-]{1,100}$/.test(model)) throw new Error('model name has unexpected characters');
    args.push('--model', model);
  }
  if (budget) {
    if (!/^\d+(\.\d+)?$/.test(String(budget))) throw new Error('ONEHOP_MAX_BUDGET_USD must be a number');
    args.push('--max-budget-usd', String(budget));
  }
  // Last, because --tools takes a list. An empty value means no tools.
  args.push('--tools', '');
  return args;
}

/** The CLI prints one JSON object, or several lines with the result object last. */
export function parseClaudeOutput(stdout) {
  const lines = stdout.trim().split(/\r?\n/).reverse();
  for (const line of lines) {
    let obj;
    try {
      obj = JSON.parse(line);
    } catch {
      continue;
    }
    if (obj && typeof obj === 'object' && (obj.type === 'result' || typeof obj.result === 'string')) return obj;
  }
  return null;
}

function sumTokens(u) {
  if (!u || typeof u !== 'object') return null;
  const parts = [u.input_tokens, u.cache_creation_input_tokens, u.cache_read_input_tokens].filter((n) => typeof n === 'number');
  return parts.length ? parts.reduce((a, b) => a + b, 0) : null;
}

export function createClaudeCliAdapter({ model, timeoutMs, runner = defaultRunner, env = process.env, sleep }) {
  const wait = sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  return {
    name: 'claude-cli',
    model: model ?? 'cli default',
    async complete({ system, user }) {
      let lastErr;
      for (let attempt = 0; attempt < 3; attempt++) {
        const cwd = makeWorkDir();
        let r;
        try {
          const systemFile = path.join(cwd, 'system-prompt.txt');
          fs.writeFileSync(systemFile, system, 'utf8');
          r = await runner.run(claudeBin(env), claudeArgs({ systemFile, model, budget: env.ONEHOP_MAX_BUDGET_USD }), { cwd, input: user, timeoutMs, env: cliEnv(env) });
        } catch (err) {
          if (err.code === 'ENOENT' || err.code === 'EINVAL') throw new Error(`claude CLI could not be started. ${INSTALL_HINT.claude}`);
          throw err;
        } finally {
          removeWorkDir(cwd);
        }
        const data = parseClaudeOutput(r.stdout);
        if (r.code === 0 && data && data.is_error !== true && typeof data.result === 'string') {
          const models = data.modelUsage && typeof data.modelUsage === 'object' ? Object.keys(data.modelUsage) : [];
          return {
            text: data.result,
            model: models[0] ?? model ?? 'cli default',
            usage: { inputTokens: sumTokens(data.usage), outputTokens: data.usage?.output_tokens ?? null, costUsd: typeof data.total_cost_usd === 'number' ? data.total_cost_usd : null },
            truncated: false,
          };
        }
        const detail = r.timedOut ? 'timed out' : `${data?.result ?? ''} ${r.stderr}`.trim().slice(0, 300) || `exit code ${r.code}`;
        lastErr = new Error(`claude CLI call failed: ${detail}`);
        if (/not logged in|please run \/login|authenticat/i.test(detail)) throw new Error('claude CLI is not signed in. Run "onehop auth login claude"');
        if (!TRANSIENT.test(detail) || attempt === 2) break;
        await wait(1000 * 2 ** attempt);
      }
      throw lastErr;
    },
  };
}
