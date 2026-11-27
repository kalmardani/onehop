#!/usr/bin/env node
// Entry point. On Node 22.5 to 22.12 (and 23.0 to 23.3) node:sqlite needs a flag, so the CLI
// starts itself once more with it and forwards termination signals, so stopping this process
// also stops a long running command such as `onehop serve`. The SQLite experimental warning is
// the only warning filtered out.
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const [major, minor] = process.versions.node.split('.').map(Number);
const needsFlag = (major === 22 && minor < 13) || (major === 23 && minor < 4);

if (needsFlag && !process.execArgv.includes('--experimental-sqlite')) {
  const child = spawn(process.execPath, ['--experimental-sqlite', ...process.execArgv, fileURLToPath(import.meta.url), ...process.argv.slice(2)], { stdio: 'inherit' });
  for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
    process.on(sig, () => {
      if (child.exitCode === null) child.kill(sig);
    });
  }
  child.on('error', (err) => {
    process.stderr.write(`onehop: cannot start Node.js again with --experimental-sqlite: ${err.message}\n`);
    process.exit(1);
  });
  child.on('exit', (code, signal) => process.exit(code ?? (signal ? 1 : 0)));
} else {
  process.removeAllListeners('warning');
  process.on('warning', (w) => {
    if (w.name === 'ExperimentalWarning' && /SQLite/i.test(w.message)) return;
    process.stderr.write(`${w.name}: ${w.message}\n`);
  });
  const { main } = await import('../src/cli.js');
  process.exitCode = await main(process.argv.slice(2));
}
