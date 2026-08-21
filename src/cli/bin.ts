#!/usr/bin/env node
// remote-my-dsh — companion CLI binary for the DSH remote-my-dsh plugin
// (PLAN.md §7). Installed via package.json "bin" → lib/cli/bin.js.
// The shebang is preserved verbatim by tsc.
import { run, printUsage } from './commands.js';

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.length === 0) {
    printUsage();
    process.exit(1);
  }
  const [command, ...rest] = args;
  if (command === 'help' || command === '--help' || command === '-h') {
    printUsage();
    process.exit(0);
  }
  try {
    await run(command, rest);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`remote-my-dsh: ${msg}`);
    process.exit(1);
  }
}

void main();
