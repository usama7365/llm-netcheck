import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createHttp } from 'node:http';
import { createServer as createHttps } from 'node:https';
import { connect, createServer as createTcp } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { rootCertificates } from 'node:tls';
import { fileURLToPath } from 'node:url';
import { get, plain } from '../lib/connect.js';
import { check, target } from '../lib/check.js';
import { bypassed, envProxy, parseMac, parseWindows, readsProxy, show } from '../lib/proxy.js';
import { judge, serve, stream } from '../lib/stream.js';

const BIN = fileURLToPath(new URL('../bin/llm-netcheck.js', import.meta.url));
const none = () => ({ url: null, pac: null });
let folder;
let publicCa;
let companyCa;
let publicSite;
let companySite;
const cleanup = [];

/** Make a root certificate, and a certificate for localhost that it signed. */
function authority(id, name, constraints = 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign') {
  const at = (file) => join(folder, `${id}-${file}`);
  const run = (...args) => execFileSync('openssl', args, { stdio: 'pipe', cwd: folder });
  writeFileSync(at('ca.cnf'), '[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n' +
    `[dn]\nCN=${name}\n[ext]\n${constraints}\nsubjectKeyIdentifier=hash\n`);
  writeFileSync(at('leaf.cnf'), '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=localhost\n');
  writeFileSync(at('leaf.ext'), 'subjectAltName=DNS:localhost,IP:127.0.0.1\nauthorityKeyIdentifier=keyid\n');
  run('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30', '-config', at('ca.cnf'),
    '-keyout', at('ca.key'), '-out', at('ca.pem'));
  run('req', '-newkey', 'rsa:2048', '-nodes', '-config', at('leaf.cnf'),
    '-keyout', at('leaf.key'), '-out', at('leaf.csr'));
  run('x509', '-req', '-in', at('leaf.csr'), '-CA', at('ca.pem'), '-CAkey', at('ca.key'),
    '-CAcreateserial', '-days', '30', '-extfile', at('leaf.ext'), '-out', at('leaf.pem'));
  const pem = readFileSync(at('ca.pem'), 'utf8');
  return { pem, file: at('ca.pem'),
    server: { key: readFileSync(at('leaf.key')), cert: readFileSync(at('leaf.pem'), 'utf8') + pem } };
}

async function listen(server) {
  const sockets = new Set();
  server.on('connection', (socket) => {
    sockets.add(socket.on('error', () => {}).on('close', () => sockets.delete(socket)));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  cleanup.push(() => { server.close(); for (const socket of sockets) socket.destroy(); });
  return server.address().port;
}

const site = (options) => listen(createHttps(options, (request, response) => {
  response.writeHead(401, { 'content-type': 'application/json' }).end('{}');
}));

/** An HTTP proxy. `answer` picks a refusal, `to` sends every tunnel to one port. */
const proxy = async ({ answer, to, seen = [] } = {}) => {
  const server = createHttp();
  server.on('connect', (request, socket) => {
    seen.push(request.headers['proxy-authorization'] ?? '');
    socket.on('error', () => {});
    const status = answer?.(request);
    if (status) return socket.end(`HTTP/1.1 ${status} No\r\n\r\n`);
    const upstream = connect(to ?? Number(request.url.split(':').pop()), '127.0.0.1', () => {
      socket.write('HTTP/1.1 200 OK\r\n\r\n');
      upstream.pipe(socket).pipe(upstream);
    }).on('error', () => socket.destroy());
    return undefined;
  });
  return `http://127.0.0.1:${await listen(server)}`;
};

/** A computer where `publicCa` is a public authority and `company` is what IT installed. */
const machine = (company = [], node = []) => (type) => ({
  bundled: [publicCa.pem], system: [publicCa.pem, ...company], default: [publicCa.pem, ...node],
})[type];
const probe = (port, env = {}, options = {}) => check(`localhost:${port}`,
  { env, stores: machine(), system: none, timeout: 1500, platform: 'linux', node: '24.0.0', ...options });
const kinds = (report) => report.problems.map(({ problem }) => problem);

before(async () => {
  folder = mkdtempSync(join(tmpdir(), 'llm-netcheck-'));
  publicCa = authority('public', 'Public Root');
  companyCa = authority('company', 'Example Corp Inspection');
  publicSite = await site(publicCa.server);
  companySite = await site(companyCa.server);
});
after(() => {
  for (const stop of cleanup) stop();
  rmSync(folder, { recursive: true, force: true });
});

test('a normal connection is fine', async () => {
  const report = await probe(publicSite);
  assert.deepEqual([report.status, report.route, report.http], ['ok', 'direct', 401]);
  assert.deepEqual(report.trusted, { node: true, httpx2: true, httpx: true, requests: true });
});

test('TLS inspection: names the signer and every client that refuses it', async () => {
  const stores = machine([companyCa.pem]);
  const report = await probe(companySite, {}, { stores });
  assert.equal(report.status, 'fail');
  assert.equal(report.inspectedBy, 'Example Corp Inspection');
  // httpx2 asks the computer, where IT has installed the certificate.
  assert.deepEqual(report.trusted, { node: false, httpx2: true, httpx: false, requests: false });
  assert.match(report.problems[0].fixes.join(), /--save-ca.*NODE_EXTRA_CA_CERTS.*SSL_CERT_FILE/);
  // Without the certificate in the system store, only IT can help.
  const missing = await probe(companySite);
  assert.doesNotMatch(missing.problems[0].fixes.join(), /--save-ca/);
  assert.equal(missing.trusted.httpx2, false);
});

test('TLS inspection: the fix it prints works, client by client', async () => {
  const stores = machine([companyCa.pem], [companyCa.pem]);
  const half = await probe(companySite, { SSL_CERT_FILE: companyCa.file }, { stores });
  assert.deepEqual(half.trusted, { node: true, httpx2: true, httpx: true, requests: false });
  assert.match(half.problems[0].detail, /not trusted by: Python requests$/);
  const done = await probe(companySite,
    { SSL_CERT_FILE: companyCa.file, REQUESTS_CA_BUNDLE: companyCa.file }, { stores });
  assert.equal(done.status, 'ok');
  assert.equal(done.inspectedBy, 'Example Corp Inspection');
  const only = await probe(companySite, {}, { stores, only: ['node'] });
  assert.equal(only.status, 'ok');
});

test('a CA file that replaces the public certificates', async () => {
  const report = await probe(publicSite, { SSL_CERT_FILE: companyCa.file });
  assert.deepEqual(kinds(report), ['ca-replaced', 'ca-replaced']);
  assert.match(report.problems[0].detail, /^SSL_CERT_FILE replaces/);
  assert.deepEqual(kinds(await probe(publicSite, { REQUESTS_CA_BUNDLE: join(folder, 'no.pem') })),
    ['ca-file']);
  assert.equal((await probe(publicSite, { REQUESTS_CA_BUNDLE: folder })).status, 'ok');
});

test('certificates that Python 3.13 refuses, as Zscaler and Netskope roots have been reported', async () => {
  const styles = {
    'Basic Constraints that are not critical': 'basicConstraints=CA:TRUE\nkeyUsage=critical,keyCertSign',
    'no Key Usage': 'basicConstraints=critical,CA:TRUE',
  };
  for (const [defect, constraints] of Object.entries(styles)) {
    const old = authority(`old${defect.length}`, 'Old Company Root', constraints);
    const port = await site(old.server);
    const env = { SSL_CERT_FILE: old.file, REQUESTS_CA_BUNDLE: old.file };
    const stores = machine([old.pem], [old.pem]);
    const report = await probe(port, env, { stores });
    assert.deepEqual([report.status, kinds(report)], ['warn', ['strict-python']]);
    assert.match(report.problems[0].detail, new RegExp(`"Old Company Root" has ${defect}`));
    // Windows and macOS verify for httpx2, without the strict rules.
    const windows = await probe(port, {}, { stores, platform: 'win32', only: ['httpx2'] });
    assert.equal(windows.status, 'ok');
    const node = await probe(port, {}, { stores, only: ['node'] });
    assert.equal(node.status, 'ok');
  }
  const good = await probe(companySite, { SSL_CERT_FILE: companyCa.file }, {
    stores: machine([companyCa.pem], [companyCa.pem]), only: ['httpx'] });
  assert.equal(good.status, 'ok');
});

test('a computer without system certificates', async () => {
  const stores = (type) => (type === 'system' ? [companyCa.pem] : [publicCa.pem]);
  assert.deepEqual(kinds(await probe(publicSite, {}, { stores })), ['no-system-ca']);
});

test('a certificate for another name is not blamed on inspection', async () => {
  const via = await proxy({ to: publicSite });
  const report = await check('other.example', { env: { HTTPS_PROXY: via, NODE_USE_ENV_PROXY: '1' },
    stores: machine(), system: none, timeout: 1500, node: '24.0.0' });
  assert.deepEqual(kinds(report), ['certificate']);
  assert.equal(report.inspectedBy, null);
});

test('a block page in place of the API', async () => {
  const page = await listen(createHttps(companyCa.server, (request, response) => {
    response.writeHead(302, { location: 'https://block.example/?user=me' }).end();
  }));
  const report = await check('api.openai.com', { env: { HTTPS_PROXY: await proxy({ to: page }),
    NODE_USE_ENV_PROXY: '1' }, stores: machine(), system: none, timeout: 1500, node: '24.0.0' });
  assert.equal(report.problems[0].problem, 'not-the-api');
  assert.match(report.problems[0].detail, /HTTP 302, sent to https:\/\/block\.example\/\)/);
});

test('proxies: login, refusal, dead address, and Node.js ignoring them', async () => {
  const seen = [];
  const login = await proxy({ seen, answer: ({ headers }) => (headers['proxy-authorization'] ? 0 : 407) });
  assert.deepEqual(kinds(await probe(publicSite, { HTTPS_PROXY: login })), ['proxy-login']);
  const withLogin = login.replace('//', '//me:p%40ss@');
  const good = await probe(publicSite, { HTTPS_PROXY: withLogin });
  assert.equal(good.status, 'ok');
  assert.equal(Buffer.from(seen.at(-1).split(' ')[1], 'base64').toString(), 'me:p@ss');
  assert.doesNotMatch(JSON.stringify(good), /p%40ss|p@ss/);

  const refusing = await proxy({ answer: () => 403 });
  assert.deepEqual(kinds(await probe(publicSite, { HTTPS_PROXY: refusing })), ['proxy-refused']);
  const dead = await probe(publicSite, { HTTPS_PROXY: 'http://127.0.0.1:1' });
  assert.deepEqual(kinds(dead), ['proxy-down']);
  assert.match(dead.problems[0].fixes[0], /unset HTTPS_PROXY/);
  assert.equal((await probe(publicSite, { HTTPS_PROXY: refusing, NO_PROXY: 'localhost' })).status, 'ok');

  // Port 1 is closed, so the proxy is the only way.
  const only = await proxy({ to: publicSite });
  const env = { HTTPS_PROXY: only };
  assert.deepEqual(kinds(await probe(1, env)), ['node-proxy']);
  assert.deepEqual(kinds(await probe(1, { ...env, NODE_USE_ENV_PROXY: '1' })), []);
  const unset = await probe(1, {}, { system: () => ({ url: new URL(only), pac: null }) });
  assert.deepEqual(kinds(unset), ['proxy-unset']);
  assert.match(unset.problems[0].fixes[0], /^set HTTPS_PROXY=http:\/\/127/);
});

test('Node.js ignores the proxy, so its certificate is judged on the direct way', async () => {
  const stores = machine([companyCa.pem]);
  // The proxy inspects, the direct way does not.
  const inspecting = { HTTPS_PROXY: await proxy({ to: companySite }) };
  const fine = await probe(publicSite, inspecting, { stores });
  assert.deepEqual(fine.trusted, { node: true, httpx2: true, httpx: false, requests: false });
  assert.deepEqual(kinds(fine), ['untrusted', 'node-route']);
  assert.doesNotMatch(fine.problems[0].detail, /Node\.js/);
  assert.match(fine.problems[1].fixes.join(), /--save-ca.*NODE_EXTRA_CA_CERTS/);
  const alone = await probe(publicSite, inspecting, { stores, only: ['node'] });
  assert.deepEqual([alone.status, kinds(alone)], ['warn', ['node-route']]);
  const told = await probe(publicSite, { ...inspecting, NODE_USE_ENV_PROXY: '1' }, { stores });
  assert.equal(told.trusted.node, false);
  assert.deepEqual(kinds(told), ['untrusted']);

  // The direct way is inspected, the proxy is not.
  const clean = { HTTPS_PROXY: await proxy({ to: publicSite }) };
  const wrong = await probe(companySite, clean, { stores });
  assert.deepEqual(wrong.trusted, { node: false, httpx2: true, httpx: true, requests: true });
  assert.deepEqual([wrong.status, kinds(wrong)], ['fail', ['node-route']]);
  assert.match(wrong.problems[0].detail, /directly.*"Example Corp Inspection"/);
  assert.match(wrong.problems[0].fixes[0], /NODE_USE_ENV_PROXY=1/);
  assert.equal((await probe(companySite, { ...clean, NODE_USE_ENV_PROXY: '1' }, { stores })).status, 'ok');

  // Refused on both ways: one problem is enough.
  const both = await probe(companySite, inspecting, { stores });
  assert.deepEqual([both.trusted.node, kinds(both)], [false, ['untrusted']]);
});

test('an older Node.js ignores the proxy even when told to use it', async () => {
  // Tried with the real versions.
  assert.deepEqual(['22.15.0', '22.20.0', '22.21.0', '23.11.1', '24.0.0', '26.15.0'].map(readsProxy),
    [false, false, true, false, true, true]);

  const stores = machine([companyCa.pem]);
  const told = async (to) => ({ HTTPS_PROXY: await proxy({ to }), NODE_USE_ENV_PROXY: '1' });
  const node = '22.15.0';
  const fine = await probe(publicSite, await told(companySite), { stores, node, only: ['node'] });
  assert.deepEqual([fine.status, fine.trusted.node, kinds(fine)], ['warn', true, ['node-route']]);
  assert.match(fine.problems[0].detail, /22\.15\.0 does not know NODE_USE_ENV_PROXY, so it ignores HTTPS_PROXY/);
  const wrong = await probe(companySite, await told(publicSite), { stores, node });
  assert.deepEqual([wrong.trusted.node, kinds(wrong)], [false, ['node-route']]);
  assert.match(wrong.problems[0].fixes[0], /update Node\.js 22\.15\.0 to 22\.21\+/);
  assert.deepEqual(kinds(await probe(1, await told(publicSite), { node })), ['node-proxy']);

  // A dead proxy stops the other clients, but not this one.
  const dead = { HTTPS_PROXY: 'http://127.0.0.1:1', NODE_USE_ENV_PROXY: '1' };
  const alone = await probe(publicSite, dead, { node, only: ['node'] });
  assert.deepEqual([alone.status, alone.route, alone.trusted.node, kinds(alone)],
    ['warn', 'direct', true, ['node-proxy']]);
  assert.deepEqual(kinds(await probe(publicSite, dead, { node })), ['proxy-down']);
  assert.deepEqual(kinds(await probe(publicSite, dead, { only: ['node'] })), ['proxy-down']);
  assert.deepEqual(kinds(await probe(1, dead, { node, only: ['node'] })), ['proxy-down']);
});

/** Forward to a site, but let `drop` look at each first packet and cut the connection. */
const firewall = (to, drop) => listen(createTcp((socket) => {
  socket.once('data', (hello) => {
    if (drop(hello)) return socket.destroy();
    const upstream = connect(to, '127.0.0.1', () => {
      upstream.write(hello);
      upstream.pipe(socket).pipe(upstream);
    }).on('error', () => socket.destroy());
    return undefined;
  });
}));

test('a firewall that drops large TLS hellos', async (t) => {
  const sizes = [];
  const port = await firewall(publicSite, (hello) => sizes.push(hello.length) && hello.length > 1000);
  const report = await probe(port);
  if (Math.max(...sizes) < 1000) return t.skip('this Node.js sends no post-quantum key share');
  assert.deepEqual(kinds(report), ['post-quantum']);
});

test('an unreliable server is not blamed on post-quantum', async () => {
  let count = 0;
  const once = await probe(await firewall(publicSite, () => ++count === 1));
  assert.deepEqual([once.status, kinds(once)], ['warn', ['unstable']]);
  // Fails twice, then works for anyone who asks.
  count = 0;
  assert.deepEqual(kinds(await probe(await firewall(publicSite, () => ++count < 3))), ['tls']);
  assert.deepEqual(kinds(await probe(await firewall(publicSite, () => true))), ['tls']);
});

test('names that do not resolve, closed ports, PAC scripts', async () => {
  const options = { env: {}, stores: machine(), system: none, timeout: 3000 };
  assert.deepEqual(kinds(await check('no-such-host.invalid', options)), ['dns']);
  const pac = await probe(1, {}, { system: () => ({ url: null, pac: 'http://pac.example/p.pac' }) });
  assert.deepEqual(kinds(pac), ['tcp']);
  assert.match(pac.problems[0].fixes[0], /pac\.example/);
});

test('streams: live, buffered, held back', async () => {
  const server = await serve(0);
  cleanup.push(() => { server.closeAllConnections(); server.close(); });
  const { port } = server.address();
  const live = await stream(`http://localhost:${port}/`, { env: {} });
  assert.equal(live.status, 'ok');
  assert.match(live.detail, /^10 events over 4/);
  // A proxy that collects the whole answer before passing it on.
  const buffering = await listen(createHttp(async (request, response) => {
    const answer = await fetch(`http://localhost:${port}/`);
    const body = await answer.text();
    response.writeHead(200, { 'content-type': 'text/event-stream' }).end(body);
  }));
  const late = await stream(`http://127.0.0.1:${buffering}/`, { env: {} });
  assert.equal(late.status, 'fail');
  const held = await listen(createHttp((request, response) => {
    response.writeHead(200, { 'content-type': 'text/event-stream' }).flushHeaders();
  }));
  assert.match((await stream(`http://127.0.0.1:${held}/`, { env: {}, seconds: 1 })).detail, /holds/);
  // The wait for an answer must not go on once the answer is there.
  const url = new URL(`http://127.0.0.1:${held}/`);
  const socket = await plain({ host: url.hostname, port: held, timeout: 1000 });
  const answer = await get(socket, url, {}, 1000);
  await new Promise((resolve) => setTimeout(resolve, 1500));
  assert.equal(answer.destroyed, false);
  socket.destroy();
  assert.equal(judge([1500, 1510, 1520], true).status, 'fail');
  assert.equal(judge([100], true).status, 'warn');
});

test('proxy settings', () => {
  assert.ok(bypassed('api.openai.com', 443, 'x.org, .openai.com'));
  assert.ok(bypassed('API.openai.com', 443, '*.openai.com'));
  assert.ok(bypassed('openai.com', 443, 'openai.com:443'));
  assert.ok(!bypassed('openai.com', 443, 'openai.com:8443'));
  assert.ok(!bypassed('notopenai.com', 443, 'openai.com'));
  assert.equal(envProxy('a.b', 443, { HTTPS_PROXY: 'proxy:8080' }).url.host, 'proxy:8080');
  assert.equal(envProxy('a.b', 443, { HTTP_PROXY: 'proxy:8080' }), null);
  assert.equal(show(new URL('http://me:secret@proxy:8080')), 'http://***@proxy:8080');
  const key = (server, on = 1) => `\r\n    ProxyEnable    REG_DWORD    0x${on}\r\n` +
    `    ProxyServer    REG_SZ    ${server}\r\n    AutoConfigURL    REG_SZ    http://x/p.pac\r\n`;
  assert.equal(parseWindows(key('corp:3128')).url.host, 'corp:3128');
  assert.equal(parseWindows(key('http=a:1;https=b:2')).url.host, 'b:2');
  assert.deepEqual(parseWindows(key('corp:3128', 0)), { url: null, pac: 'http://x/p.pac' });
  const mac = '  HTTPSEnable : 1\n  HTTPSPort : 3128\n  HTTPSProxy : corp\n';
  assert.equal(parseMac(mac).url.host, 'corp:3128');
  assert.deepEqual(parseMac('  HTTPSEnable : 0\n'), { url: null, pac: null });
});

test('command line', async () => {
  const run = (...args) => new Promise((resolve) => {
    execFile(process.execPath, [BIN, ...args], (error, stdout, stderr) => {
      resolve({ status: error?.code ?? 0, stdout, stderr });
    });
  });
  const [bad, scheme, option, client, closed, saved] = await Promise.all([
    run('http://x'), run('::'), run('--nope'), run('--client', 'ruby'),
    run('localhost:1', '--json', '--timeout', '1'), run('--save-ca', join(folder, 'all.pem')),
  ]);
  for (const result of [bad, scheme, option, client]) {
    assert.equal(result.status, 2);
    assert.match(result.stderr, /^llm-netcheck: .+\n$/);
  }
  assert.equal(closed.status, 1);
  assert.equal(JSON.parse(closed.stdout)[0].status, 'fail');
  assert.equal(saved.status, 0);
  const pem = readFileSync(join(folder, 'all.pem'), 'utf8');
  assert.ok(pem.split('BEGIN CERTIFICATE').length > rootCertificates.length);
  assert.equal(target('api.openai.com').url.href, 'https://api.openai.com/v1/models');
});
