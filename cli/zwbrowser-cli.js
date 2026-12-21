#!/usr/bin/env node
/**
 * @fileoverview Command-Line Interface for ZWBrowser Open Toolkit.
 *
 * Usage:
 *   node cli/zwbrowser-cli.js validate <profile.json>
 *   node cli/zwbrowser-cli.js clean-proxies <proxies.txt> [--format uri|colon|json] [--scheme socks5|http]
 *   node cli/zwbrowser-cli.js convert-cookies <cookies.txt|json> [--to zwbrowser|extension-json|netscape] [--env "Shop 01"]
 */

import fs from 'node:fs';
import {
  validateFingerprintConsistency,
  cleanProxyBatch,
  convertCookies
} from '../src/index.js';

const args = process.argv.slice(2);
const command = args[0];

function getFlag(name, fallback) {
  const idx = args.indexOf(name);
  return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : fallback;
}

function printHelp() {
  console.log(`ZWBrowser Open Toolkit CLI (https://zwbrowser.com)

Commands:
  validate <profile.json>                  Audit a browser fingerprint JSON profile for anti-fraud contradictions
  clean-proxies <file> [--format uri]      Parse, deduplicate, and format proxy lists (uri | colon | json)
  convert-cookies <file> [--to zwbrowser]  Convert cookies between Netscape, Extension JSON, and ZWBrowser format
`);
}

if (!command || command === '--help' || command === '-h') {
  printHelp();
  process.exit(0);
}

try {
  const filePath = args[1];
  if (!filePath || !fs.existsSync(filePath)) {
    console.error(`Error: Input file not found: ${filePath || '(missing path)'}`);
    process.exit(1);
  }
  const content = fs.readFileSync(filePath, 'utf8');

  if (command === 'validate') {
    const profile = JSON.parse(content);
    const report = validateFingerprintConsistency(profile);
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.passed ? 0 : 2);
  } else if (command === 'clean-proxies') {
    const outputFormat = getFlag('--format', 'uri');
    const defaultScheme = getFlag('--scheme', 'socks5');
    const res = cleanProxyBatch(content, { outputFormat, defaultScheme });
    console.log(res.formattedOutput);
    console.error(`\n[Summary] Valid: ${res.entries.length} | Duplicates removed: ${res.duplicatesRemoved} | Errors: ${res.errors.length}`);
  } else if (command === 'convert-cookies') {
    const targetFormat = getFlag('--to', 'zwbrowser');
    const environmentName = getFlag('--env', 'Imported Profile');
    const res = convertCookies(content, { targetFormat, environmentName });
    console.log(res.output);
    console.error(`\n[Summary] Converted ${res.cookieCount} cookies across ${res.siteCount} sites (${res.sourceFormat} -> ${res.targetFormat})`);
  } else {
    console.error(`Unknown command: ${command}`);
    printHelp();
    process.exit(1);
  }
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exit(1);
}
