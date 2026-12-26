import { createServer } from 'node:http';
import { AGENT } from './check.js';
import { get, plain, secure } from './connect.js';
import { envProxy } from './proxy.js';

/** Decide from arrival times (ms) whether events came as they were sent. */
export function judge(times, ended) {
  if (!times.length) {
    return { status: 'fail', detail: ended ? 'the stream ended without any data'
      : 'headers arrived, but no data: something on the way holds the stream back' };
  }
  const spread = times.at(-1) - times[0];
  if (times.length > 1 && times[0] > 1000 && spread < 200) {
    return { status: 'fail', detail: `all ${times.length} events arrived together after ` +
      `${(times[0] / 1000).toFixed(1)} s: something on the way buffers the stream` };
  }
  if (times.length < 2) return { status: 'warn', detail: 'only one event arrived, too few to judge' };
  return { status: 'ok', detail: `${times.length} events over ${(spread / 1000).toFixed(1)} s, ` +
    `first after ${Math.round(times[0])} ms` };
}

/** Read a server-sent event stream for a few seconds and time every event. */
export async function stream(address, { env = process.env, timeout = 10000, seconds = 10, ca } = {}) {
  const url = new URL(address);
  const host = url.hostname.replace(/^\[|\]$/g, '');
  const clear = url.protocol === 'http:';
  const port = Number(url.port) || (clear ? 80 : 443);
  const options = { host, port, ca, timeout, proxy: envProxy(host, port, env)?.url };
  const socket = clear ? await plain(options) : (await secure(options)).socket;
  const started = performance.now();
  const answer = await get(socket, url, { ...AGENT, accept: 'text/event-stream' }, seconds * 1000);
  const type = answer.headers['content-type'] ?? '';
  if (answer.statusCode !== 200 || !type.includes('text/event-stream')) {
    socket.destroy();
    return { status: 'fail', detail: `not an event stream: HTTP ${answer.statusCode}, ${type || 'no type'}` };
  }
  const times = [];
  let tail = '';
  const ended = await new Promise((resolve) => {
    const timer = setTimeout(() => resolve(false), seconds * 1000);
    const stop = () => { clearTimeout(timer); resolve(true); };
    answer.setEncoding('utf8').on('data', (text) => {
      const parts = (tail + text).replaceAll('\r\n', '\n').split('\n\n');
      tail = parts.pop();
      const now = performance.now() - started;
      for (const part of parts) if (/^data:/m.test(part)) times.push(now);
    }).on('end', stop).on('close', stop).on('error', stop);
  });
  socket.destroy();
  return judge(times, ended);
}

/** A test stream to put behind the proxy in question: ten events, half a second apart. */
export function serve(port) {
  const server = createServer((request, response) => {
    response.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
    let count = 0;
    const timer = setInterval(() => {
      response.write(`data: ${++count}\n\n`);
      if (count === 10) response.end();
      if (count === 10) clearInterval(timer);
    }, 500);
    response.on('close', () => clearInterval(timer));
  });
  return new Promise((resolve, reject) => {
    server.on('error', reject).listen(port, () => resolve(server));
  });
}
