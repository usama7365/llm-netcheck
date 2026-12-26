import { request as http } from 'node:http';
import { request as https } from 'node:https';
import { connect as tcp, isIP } from 'node:net';
import { connect as tls } from 'node:tls';

/** An error that knows which step failed: dns, tcp, proxy, tls or http. */
export class StepError extends Error {
  constructor(step, code, message, status) {
    super(message);
    Object.assign(this, { step, code, status });
  }
}

/** Wait for `event`, or fail when the socket breaks or `timeout` passes. */
function until(socket, event, step, timeout) {
  return new Promise((resolve, reject) => {
    const settle = (finish, value) => {
      clearTimeout(timer);
      socket.off(event, done).off('error', failed).off('close', closed);
      finish(value);
    };
    const fail = (code, message) => {
      settle(reject, new StepError(step, code, message));
      socket.on('error', () => {}).destroy();
    };
    const done = (value) => settle(resolve, value);
    const failed = (error) => fail(error.code ?? 'ERROR', error.message);
    const closed = () => fail('ECONNRESET', 'connection closed');
    const timer = setTimeout(() => fail('TIMEOUT', `no answer in ${timeout / 1000} s`), timeout);
    socket.on(event, done).on('error', failed).on('close', closed);
  });
}

async function open(host, port, timeout) {
  const socket = tcp({ host, port });
  try {
    await until(socket, 'connect', 'tcp', timeout);
  } catch (error) {
    if (error.code === 'ENOTFOUND' || error.code === 'EAI_AGAIN') error.step = 'dns';
    throw error;
  }
  return socket;
}

/** Ask an HTTP proxy for a tunnel. */
async function tunnel(proxy, host, port, timeout) {
  if (!/^https?:$/.test(proxy.protocol)) {
    throw new StepError('proxy', 'UNSUPPORTED', `${proxy.protocol}// proxies are not supported`);
  }
  const secure = proxy.protocol === 'https:';
  const name = proxy.hostname.replace(/^\[|\]$/g, '');
  let socket;
  try {
    socket = await open(name, Number(proxy.port) || (secure ? 443 : 80), timeout);
    if (secure) {
      socket = tls({ socket, servername: isIP(name) ? '' : name, rejectUnauthorized: false });
      await until(socket, 'secureConnect', 'proxy', timeout);
    }
  } catch (error) {
    throw new StepError('proxy', 'UNREACHABLE', error.message);
  }
  const target = `${isIP(host) === 6 ? `[${host}]` : host}:${port}`;
  const login = decodeURIComponent(proxy.username) + ':' + decodeURIComponent(proxy.password);
  const auth = proxy.username
    ? `Proxy-Authorization: Basic ${Buffer.from(login).toString('base64')}\r\n` : '';
  socket.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n${auth}\r\n`);
  let head = '';
  while (!head.includes('\r\n\r\n') && head.length < 65536) {
    head += (await until(socket, 'data', 'proxy', timeout)).toString('latin1');
  }
  const status = Number(/^HTTP\/1\.\d (\d{3})/.exec(head)?.[1]);
  if (status !== 200) {
    socket.destroy();
    throw new StepError('proxy', 'REFUSED', `the proxy answered ${status || 'something else'}`, status);
  }
  socket.pause();
  return socket;
}

/** Everyone in the chain the server sent, from the server's certificate up. */
function chainOf(socket) {
  const chain = [];
  const name = (part) => part?.CN ?? part?.O ?? 'unknown';
  for (let cert = socket.getPeerCertificate(true); cert?.raw; cert = cert.issuerCertificate) {
    if (chain.some((seen) => seen.id === cert.fingerprint256)) break;
    chain.push({ id: cert.fingerprint256, der: cert.raw, subject: name(cert.subject), issuer: name(cert.issuer) });
  }
  return chain;
}

/** Open a connection without TLS, directly or through a proxy. */
export const plain = ({ host, port, proxy, timeout }) => (proxy
  ? tunnel(proxy, host, port, timeout) : open(host, port, timeout));

/**
 * Open a TLS connection, directly or through a proxy. A certificate that `ca` does not cover is
 * reported in `certificate` and does not stop the connection.
 */
export async function secure({ host, port, proxy, ca, curves, timeout }) {
  const raw = await plain({ host, port, proxy, timeout });
  const socket = tls({
    socket: raw,
    host,
    servername: isIP(host) ? '' : host,
    ca,
    rejectUnauthorized: false,
    ALPNProtocols: ['http/1.1'],
    ...(curves && { ecdhCurve: curves }),
  });
  await until(socket, 'secureConnect', 'tls', timeout);
  const problem = socket.authorizationError;
  return {
    socket,
    chain: chainOf(socket),
    certificate: socket.authorized ? null : String(problem?.code ?? problem),
  };
}

/** Send one GET over an open connection. */
export function get(socket, url, headers, timeout) {
  return new Promise((resolve, reject) => {
    const fail = (code, message) => {
      reject(new StepError('http', code, message));
      socket.destroy();
    };
    const call = (url.protocol === 'http:' ? http : https)(url, { createConnection: () => socket, headers });
    call.on('error', (error) => fail(error.code ?? 'ERROR', error.message));
    call.setTimeout(timeout, () => fail('TIMEOUT', `no answer in ${timeout / 1000} s`));
    call.on('response', (answer) => {
      call.setTimeout(0); // From here on the reader keeps the time.
      resolve(answer);
    }).end();
  });
}
