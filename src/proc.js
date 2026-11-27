// Every child process onehop starts goes through this file. Argument arrays only, shell: false,
// a timeout, an output cap.
//
// Windows. npm installs CLIs as .cmd shims, which CreateProcess cannot start directly. The
// command is resolved with PATH and PATHEXT. An .exe is spawned directly. A .cmd or .bat goes
// through cmd.exe /d /s /c with every argument quoted and every cmd metacharacter escaped, and
// arguments that cmd cannot carry safely (%, ", line breaks, NUL) are refused. A timeout ends
// the whole process tree with taskkill, because killing cmd.exe alone leaves the CLI running.
import { spawn } from 'node:child_process';
import { existsSync, statSync } from 'node:fs';
import { extname, win32 } from 'node:path';

const DEFAULT_CAP = 8 * 1024 * 1024;

const isFile = (p) => {
  try {
    return existsSync(p) && statSync(p).isFile();
  } catch {
    return false;
  }
};

function pathExts(env) {
  return String(env.PATHEXT ?? '.COM;.EXE;.BAT;.CMD')
    .split(';')
    .filter(Boolean)
    .map((e) => e.toLowerCase());
}

/** Find the file Windows would run for a bare command name. */
export function findWindowsExecutable(bin, env = process.env, exists = isFile) {
  if (/[\\/]/.test(bin) || win32.isAbsolute(bin)) {
    if (extname(bin)) return exists(bin) ? bin : null;
    for (const ext of pathExts(env)) if (exists(bin + ext)) return bin + ext;
    return exists(bin) ? bin : null;
  }
  const dirs = String(env.PATH ?? env.Path ?? '').split(';').filter(Boolean);
  for (const dir of dirs) {
    const base = win32.join(dir.replace(/^"|"$/g, ''), bin);
    if (extname(bin) && exists(base)) return base;
    for (const ext of pathExts(env)) if (exists(base + ext)) return base + ext;
  }
  return null;
}

const CMD_META = /([()\][%!^"`<>&|;, *?])/g;

/** Quote one argument for cmd.exe /s /c, refusing what cmd cannot carry safely. */
export function quoteForCmd(arg) {
  const s = String(arg);
  if (/[%"\r\n\0]/.test(s)) throw new Error('argument contains a character that cannot be passed safely through cmd.exe (%, ", line break or NUL)');
  let q = s.replace(/(\\*)$/, '$1$1');
  q = `"${q}"`;
  return q.replace(CMD_META, '^$1');
}

/** What to pass to spawn for bin and args on this platform. */
export function resolveCommand(bin, args, { platform = process.platform, env = process.env, exists } = {}) {
  if (platform !== 'win32') return { command: bin, args, options: {} };
  const found = findWindowsExecutable(bin, env, exists) ?? bin;
  const ext = extname(found).toLowerCase();
  if (ext === '.cmd' || ext === '.bat') {
    const line = [quoteForCmd(found), ...args.map(quoteForCmd)].join(' ');
    return { command: env.ComSpec || env.COMSPEC || 'cmd.exe', args: ['/d', '/s', '/c', `"${line}"`], options: { windowsVerbatimArguments: true }, shim: found };
  }
  return { command: found, args, options: {} };
}

export function killTree(child, platform = process.platform) {
  if (platform === 'win32' && child.pid) {
    try {
      const k = spawn('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
      k.on('error', () => child.kill());
      return;
    } catch {
      // Fall through to a plain kill.
    }
  }
  child.kill('SIGKILL');
}

/**
 * Start a long running child with pipes (an MCP server). The caller owns the child.
 * @returns {import('node:child_process').ChildProcess}
 */
export function spawnPiped(bin, args, { cwd, env = process.env, spawnImpl = spawn, platform = process.platform } = {}) {
  if (!Array.isArray(args)) throw new TypeError('args must be an array');
  const r = resolveCommand(bin, args, { platform, env });
  return spawnImpl(r.command, r.args, { cwd, env, shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'], ...r.options });
}

/**
 * Run a command to completion and collect its output.
 * @returns {Promise<{code: number|null, stdout: string, stderr: string, timedOut: boolean, truncated: boolean, ms: number}>}
 */
export function run(cmd, args, opts = {}) {
  if (!Array.isArray(args)) throw new TypeError('args must be an array');
  const started = Date.now();
  const cap = opts.maxBytes ?? DEFAULT_CAP;
  const platform = opts.platform ?? process.platform;
  return new Promise((resolve, reject) => {
    let child;
    try {
      child = spawnPiped(cmd, args, { cwd: opts.cwd, env: opts.env ?? process.env, spawnImpl: opts.spawnImpl, platform });
    } catch (err) {
      reject(err);
      return;
    }
    const out = [];
    const errOut = [];
    let outLen = 0;
    let errLen = 0;
    let truncated = false;
    let timedOut = false;
    const timer = opts.timeoutMs
      ? setTimeout(() => {
          timedOut = true;
          killTree(child, platform);
        }, opts.timeoutMs)
      : null;
    child.stdout.on('data', (chunk) => {
      if (outLen < cap) {
        out.push(chunk);
        outLen += chunk.length;
      } else truncated = true;
    });
    child.stderr.on('data', (chunk) => {
      if (errLen < cap) {
        errOut.push(chunk);
        errLen += chunk.length;
      } else truncated = true;
    });
    child.on('error', (err) => {
      if (timer) clearTimeout(timer);
      reject(err);
    });
    child.on('close', (code) => {
      if (timer) clearTimeout(timer);
      resolve({
        code,
        stdout: Buffer.concat(out).toString('utf8').slice(0, cap),
        stderr: Buffer.concat(errOut).toString('utf8').slice(0, cap),
        timedOut,
        truncated,
        ms: Date.now() - started,
      });
    });
    child.stdin.on('error', () => {});
    child.stdin.end(opts.input ?? '');
  });
}

/** Run a command attached to the user's terminal, for the official sign in of a vendor CLI. */
export function runInteractive(cmd, args, opts = {}) {
  return new Promise((resolve, reject) => {
    const r = resolveCommand(cmd, args, { env: opts.env ?? process.env });
    const child = spawn(r.command, r.args, { cwd: opts.cwd, env: opts.env ?? process.env, shell: false, stdio: 'inherit', ...r.options });
    child.on('error', reject);
    child.on('close', (code) => resolve(code));
  });
}

export const defaultRunner = { run, runInteractive };

/** Environment for child processes: the user's env without anything that looks like a secret. */
export function scrubbedEnv(env = process.env, extra = {}) {
  const out = {};
  for (const [key, value] of Object.entries(env)) {
    if (/TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|API_KEY|APIKEY|PRIVATE_KEY|_KEY$/i.test(key)) continue;
    if (key.startsWith('ONEHOP_')) continue;
    out[key] = value;
  }
  delete out.NODE_TEST_CONTEXT;
  return { ...out, ...extra };
}
