#!/usr/bin/env node




import { runWatchdog } from './guard.mjs';

runWatchdog(process.argv.slice(2))
  .then((code) => process.exit(code))
  .catch((err) => {
    process.stderr.write(`[watchdog] 崩溃：${err?.stack || err}\n`);
    
    process.exit(3);
  });
