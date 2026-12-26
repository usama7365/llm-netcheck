#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { check, DEFAULTS, target } from '../lib/check.js';
import { serve, stream } from '../lib/stream.js';
import { bundle } from '../lib/trust.js';

const HELP = `Usage: llm-netcheck [host or https URL...] [options]

Find out why AI tools cannot connect from this network, and how to fix it.
Without a host it checks ${DEFAULTS.join(', ')}.

  --client NAME     only judge these clients: node, httpx, requests; repeatable
  --save-ca FILE    write the public certificates plus those this computer trusts
  --stream URL      check that a server-sent event stream arrives live
  --serve PORT      run a test stream, to put behind a proxy and read with --stream
  --timeout SEC     how long to wait for each step (default: 10)
  --json            print machine-readable output
  --version         print the version
  --help            print this help

No API key is used or needed. Exit codes: 0 fine, 1 problems found, 2 wrong usage.`;

const MARK = { ok: 'OK  ', warn: 'WARN', fail: 'FAIL' };

/** Hosts behind the same proxy mostly share one problem: explain it once. */
const explained = new Map();

function print(report) {
  const time = report.ms === undefined ? '' : `, ${report.ms} ms`;
  console.log(`${MARK[report.status]} ${report.host}  ${report.route}${time}`);
  if (report.inspectedBy && !report.problems.some(({ problem }) => problem === 'untrusted')) {
    console.log(`     certificate signed by "${report.inspectedBy}", trusted by every client checked`);
  }
  for (const { detail, fixes } of report.problems) {
    if (fixes.length && explained.has(detail)) {
      console.log(`     same problem as ${explained.get(detail)}`);
      continue;
    }
    explained.set(detail, report.host);
    console.log(`     ${detail}`);
    for (const fix of fixes) console.log(`       -> ${fix}`);
  }
}

async function main() {
  const { values: options, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      client: { type: 'string', multiple: true, default: ['node', 'httpx', 'requests'] },
      'save-ca': { type: 'string' },
      stream: { type: 'string' },
      serve: { type: 'string' },
      timeout: { type: 'string', default: '10' },
      json: { type: 'boolean' },
      version: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  const usage = (message) => {
    console.error(`llm-netcheck: ${message}`);
    return 2;
  };
  if (options.help) {
    console.log(HELP);
    return 0;
  }
  if (options.version) {
    const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url)));
    console.log(`llm-netcheck ${version}`);
    return 0;
  }
  const timeout = Number(options.timeout) * 1000;
  if (!(timeout > 0)) return usage('--timeout needs a number of seconds');
  const wrong = options.client.find((name) => !['node', 'httpx', 'requests'].includes(name));
  if (wrong) return usage(`unknown client: ${wrong}`);
  if (options['save-ca']) {
    const pem = bundle();
    writeFileSync(options['save-ca'], pem);
    console.log(`${pem.split('BEGIN CERTIFICATE').length - 1} certificates written to ${options['save-ca']}`);
    return 0;
  }
  if (options.serve) {
    const port = Number(options.serve);
    if (!Number.isInteger(port) || port < 0 || port > 65535) return usage('--serve needs a port');
    const server = await serve(port);
    console.log(`test stream on port ${server.address().port}, stop with Ctrl+C`);
    return null;
  }
  if (options.stream) {
    let result;
    if (!/^https?:\/\//i.test(options.stream) || !URL.canParse(options.stream)) {
      return usage(`not an http(s) URL: ${options.stream}`);
    }
    try {
      result = await stream(options.stream, { timeout });
    } catch (error) {
      result = { status: 'fail', detail: error.message };
    }
    if (options.json) console.log(JSON.stringify({ url: options.stream, ...result }, null, 2));
    else {
      console.log(`${MARK[result.status]} ${options.stream}\n     ${result.detail}`);
      if (/holds|buffers/.test(result.detail)) {
        console.log('       -> turn off response buffering on the proxy (nginx: proxy_buffering off), ' +
          'or send the header X-Accel-Buffering: no');
      }
    }
    return result.status === 'fail' ? 1 : 0;
  }
  const hosts = positionals.length ? positionals : DEFAULTS;
  for (const host of hosts) {
    try {
      target(host);
    } catch (error) {
      return usage(error.code === 'ERR_INVALID_URL' ? `not a host or URL: ${host}` : error.message);
    }
  }
  const reports = await Promise.all(hosts.map((host) => check(host, { timeout, only: options.client })));
  if (options.json) console.log(JSON.stringify(reports, null, 2));
  else {
    reports.forEach(print);
    if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') {
      console.log('WARN NODE_TLS_REJECT_UNAUTHORIZED=0 is set: Node.js accepts any certificate. Remove it.');
    }
  }
  return reports.some(({ status }) => status === 'fail') ? 1 : 0;
}

try {
  const code = await main();
  if (code !== null) process.exit(code);
} catch (error) {
  console.error(error.code?.startsWith?.('ERR_PARSE_ARGS') ? `llm-netcheck: ${error.message}` : error);
  process.exit(2);
}
