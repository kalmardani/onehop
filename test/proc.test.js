// Child processes: Windows command resolution (checked on every OS with a fake file system),
// a real child with stdin, a timeout and a missing binary, and the scrubbed environment.
import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { quoteForCmd, resolveCommand, findWindowsExecutable, run, scrubbedEnv } from '../src/proc.js';
import { ROOT } from './_helpers.js';

test('Windows resolution finds .cmd shims with PATHEXT and quotes for cmd.exe', () => {
  const env = { PATH: 'C:\\Windows;C:\\Users\\A B\\AppData\\Roaming\\npm', PATHEXT: '.COM;.EXE;.BAT;.CMD', ComSpec: 'C:\\Windows\\system32\\cmd.exe' };
  const files = new Set(['C:\\Users\\A B\\AppData\\Roaming\\npm\\claude.cmd', 'C:\\Tools\\codex.exe']);
  const exists = (p) => files.has(p);
  assert.equal(findWindowsExecutable('claude', env, exists), 'C:\\Users\\A B\\AppData\\Roaming\\npm\\claude.cmd');
  assert.equal(findWindowsExecutable('nothing', env, exists), null);
  const r = resolveCommand('claude', ['-p', '--tools', '', '--system-prompt-file', 'C:\\Temp\\oh (1)\\s.txt'], { platform: 'win32', env, exists });
  assert.equal(r.command, 'C:\\Windows\\system32\\cmd.exe');
  assert.deepEqual(r.args.slice(0, 3), ['/d', '/s', '/c']);
  assert.equal(r.options.windowsVerbatimArguments, true);
  assert.equal(r.args[3], '"^"C:\\Users\\A^ B\\AppData\\Roaming\\npm\\claude.cmd^" ^"-p^" ^"--tools^" ^"^" ^"--system-prompt-file^" ^"C:\\Temp\\oh^ ^(1^)\\s.txt^""');
  assert.deepEqual(resolveCommand('C:\\Tools\\codex', ['exec'], { platform: 'win32', env, exists }), { command: 'C:\\Tools\\codex.exe', args: ['exec'], options: {} });
  assert.deepEqual(resolveCommand('claude', ['-p'], { platform: 'linux', env: {} }), { command: 'claude', args: ['-p'], options: {} });
  assert.equal(quoteForCmd('a&b|c'), '^"a^&b^|c^"');
  assert.equal(quoteForCmd('dir\\'), '^"dir\\\\^"');
  for (const bad of ['%PATH%', 'say "hi"', 'two\nlines']) assert.throws(() => quoteForCmd(bad), /cannot be passed safely/);
});

test('run: a real child gets stdin, a hung child is killed, a missing binary rejects', { timeout: 30_000 }, async () => {
  const echo = await run(process.execPath, ['-e', 'process.stdin.pipe(process.stdout)'], { input: 'hello', timeoutMs: 20_000 });
  assert.deepEqual([echo.code, echo.stdout, echo.timedOut], [0, 'hello', false]);
  const hung = await run(process.execPath, ['-e', 'setTimeout(() => {}, 60000)'], { timeoutMs: 300 });
  assert.equal(hung.timedOut, true);
  await assert.rejects(run(path.join(ROOT, 'no-such-binary-here'), [], { timeoutMs: 5000 }), { code: 'ENOENT' });
  assert.throws(() => run('x', 'not an array'), TypeError);
});

test('child environments lose secrets and onehop variables', () => {
  const env = scrubbedEnv({ PATH: '/bin', HOME: '/h', OPENAI_API_KEY: 'k', ONEHOP_BROKER_TOKEN: 't', GITHUB_TOKEN: 'g', DB_PASSWORD: 'p', SIGNING_PRIVATE_KEY: 'x', NODE_TEST_CONTEXT: 'child' }, { EXTRA: '1' });
  assert.deepEqual(env, { PATH: '/bin', HOME: '/h', EXTRA: '1' });
});
