import { getCACertificates } from 'node:tls';
import { get, secure } from './connect.js';
import { envProxy, readsProxy, show, systemProxy } from './proxy.js';
import { strictDefects } from './strict.js';
import { clients, CLIENTS } from './trust.js';

/** These answer an anonymous request with a JSON error, so anything else is not the API. */
const APIS = {
  'api.anthropic.com': '/v1/models',
  'api.openai.com': '/v1/models',
  'generativelanguage.googleapis.com': '/v1beta/models',
  'api.mistral.ai': '/v1/models',
  'openrouter.ai': '/api/v1/key',
};
export const DEFAULTS = Object.keys(APIS).slice(0, 3);
export const AGENT = { 'user-agent': 'llm-netcheck', accept: '*/*' };

export function target(text) {
  const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `https://${text}`);
  if (url.protocol !== 'https:') throw new Error(`only https:// addresses can be checked: ${text}`);
  const known = APIS[url.hostname];
  if (known && url.pathname === '/') url.pathname = known;
  return { url, known: Boolean(known), host: url.hostname.replace(/^\[|\]$/g, ''),
    port: Number(url.port) || 443 };
}

const UNTRUSTED = new Set(['SELF_SIGNED_CERT_IN_CHAIN', 'DEPTH_ZERO_SELF_SIGNED_CERT',
  'UNABLE_TO_GET_ISSUER_CERT', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'CERT_UNTRUSTED']);

/** Find out how a host can be reached. Returns { route, connection } or { problem, fixes }. */
async function reach(options, { env, system }) {
  const { host, port } = options;
  const attempt = async (proxy, curves) => {
    try {
      return { connection: await secure({ ...options, proxy, curves }) };
    } catch (error) {
      return { error };
    }
  };
  const asked = envProxy(host, port, env);
  const route = asked ? { proxy: asked.url, from: asked.from } : { proxy: null };
  const first = await attempt(asked?.url);
  if (first.connection) return { route, ...first };
  const { error } = first;
  if (error.step === 'tls' || error.step === 'tcp') {
    // One lost connection proves nothing.
    const second = await attempt(asked?.url);
    if (second.connection) return { route, ...second, unstable: error.message };
  }

  if (error.step === 'proxy') {
    const name = `${show(asked.url)} (${asked.from})`;
    if (error.code === 'UNSUPPORTED') return { problem: 'proxy', detail: error.message, fixes: [] };
    if (error.status === 407) {
      return { problem: 'proxy-login', detail: `the proxy ${name} wants a login`, fixes: [
        `put it in the address: ${asked.from}=http://user:password@${asked.url.host}`,
        'if your company uses Kerberos or NTLM, run a local helper such as cntlm or px'] };
    }
    if (error.status) {
      return { problem: 'proxy-refused',
        detail: `the proxy ${name} does not allow this host: it answered ${error.status}`,
        fixes: [`ask IT to allow ${host}:${port}`] };
    }
    const direct = await attempt(null);
    direct.connection?.socket.destroy();
    return { problem: 'proxy-down', detail: `the proxy ${name} does not work: ${error.message}`,
      fixes: [direct.connection ? `the host works without it: unset ${asked.from}, or add ${host} to NO_PROXY`
        : `correct the address in ${asked.from}`] };
  }

  if (error.step === 'tls') {
    // A post-quantum key share makes the first packet too big for some firewalls.
    // An unreliable server looks the same once, so the pattern has to hold.
    const works = async (curves) => {
      const { connection } = await attempt(asked?.url, curves);
      connection?.socket.destroy();
      return Boolean(connection);
    };
    const classic = 'X25519:P-256';
    if (await works(classic) && !await works() && await works(classic)) {
      return { problem: 'post-quantum',
        detail: `the network drops the larger TLS hello of post-quantum key exchange: ${error.message}; ` +
          'with classic key exchange the same host answers',
        fixes: ['ask IT to update the firewall, or to let split TLS ClientHello messages through',
          "until then, in Node.js: tls.DEFAULT_ECDH_CURVE = 'X25519:P-256'"] };
    }
  }

  const os = asked ? { url: null, pac: null } : system();
  if (os.url) {
    const viaSystem = await attempt(os.url);
    if (viaSystem.connection || viaSystem.error.status) {
      viaSystem.connection?.socket.destroy();
      return { problem: 'proxy-unset',
        detail: `no direct way out (${error.message}), but the system proxy ${show(os.url)} answers. ` +
          'Browsers use it, command line tools do not',
        fixes: [`set HTTPS_PROXY=${show(os.url)}`, 'for Node.js 22.21+ also set NODE_USE_ENV_PROXY=1'] };
    }
  }
  const what = { dns: 'the name cannot be resolved', tcp: 'cannot connect',
    tls: 'the connection is cut during the TLS handshake' }[error.step];
  return { problem: error.step, detail: `${what}: ${error.message}`, fixes: [
    os.pac ? `your system gets its proxy from ${os.pac}: open it, find the proxy, and set HTTPS_PROXY`
      : `ask IT to allow ${host}:${port}, or which proxy to set in HTTPS_PROXY`] };
}

/** Check one address the way a program on this machine would use it. */
export async function check(text, { env = process.env, stores = getCACertificates,
  system = systemProxy, timeout = 10000, only = CLIENTS,
  platform = process.platform, node = process.versions.node } = {}) {
  const { url, known, host, port } = target(text);
  const report = { host: url.host, status: 'ok', route: 'direct', inspectedBy: null, trusted: {},
    problems: [] };
  const add = (status, problem, detail, fixes = []) => {
    if (report.status !== 'fail') report.status = status;
    report.problems.push({ status, problem, detail, fixes });
  };
  const base = { host, port, timeout };
  const started = performance.now();
  // Unless told otherwise, Node.js ignores the proxy. Older versions cannot be told.
  const asked = env.NODE_USE_ENV_PROXY === '1';
  const able = readsProxy(node);
  const nodeIgnores = !(asked && able);
  const ignoring = (from) => (asked ? `Node.js ${node} does not know NODE_USE_ENV_PROXY, so it ignores ${from}`
    : `Node.js ignores ${from} by default`);
  const useProxy = able ? 'set NODE_USE_ENV_PROXY=1 (Node.js 22.21+ or 24+)'
    : `update Node.js ${node} to 22.21+ or 24+, and set NODE_USE_ENV_PROXY=1`;
  const start = { ...base, ca: stores('bundled') };
  let reached = await reach(start, { env, system });
  if (reached.problem?.startsWith('proxy') && nodeIgnores && envProxy(host, port, env) &&
    only.every((id) => id === 'node')) {
    // Nobody asked about a client that uses this proxy.
    const without = await reach(start, { env: {}, system });
    if (!without.problem) {
      add('warn', 'node-proxy', `${reached.detail}. ${ignoring(envProxy(host, port, env).from)} ` +
        'and connects directly, which works', reached.fixes);
      reached = without;
    }
  }
  if (reached.problem) {
    add('fail', reached.problem, reached.detail, reached.fixes);
    return report;
  }
  const { route, connection } = reached;
  if (reached.unstable) {
    add('warn', 'unstable', `the first try failed, the second worked: ${reached.unstable}`);
  }
  report.ms = Math.round(performance.now() - started);
  if (route.proxy) report.route = `${show(route.proxy)} (${route.from})`;

  try {
    const answer = await get(connection.socket, url, AGENT, timeout);
    const type = answer.headers['content-type'] ?? '';
    report.http = answer.statusCode;
    if (known && !type.includes('json')) {
      const to = answer.headers.location ? `, sent to ${answer.headers.location.split('?')[0]}` : '';
      add('fail', 'not-the-api', `a web page answered in place of the API (HTTP ${answer.statusCode}${to})`,
        [`open https://${url.host} in a browser: it is usually a block page or a login page`]);
    }
  } catch (error) {
    add('fail', 'http', `connected, but the request failed: ${error.message}`);
  } finally {
    connection.socket.destroy();
  }

  // Ask again with the certificates each client trusts, once for every different list.
  const answers = new Map([[JSON.stringify(stores('bundled').map((pem) => pem.trim())),
    connection.certificate]]);
  const verdict = async (ca) => {
    const id = JSON.stringify(ca);
    if (!answers.has(id)) {
      const options = { ...base, proxy: route.proxy, ca };
      const again = await secure(options).catch(() => secure(options));
      again.socket.destroy();
      answers.set(id, again.certificate);
    }
    return answers.get(id);
  };
  const refused = [];
  // Going around the proxy, Node.js may meet another certificate.
  const ignores = Boolean(route.proxy) && only.includes('node') && nodeIgnores;
  const direct = ignores && await secure({ ...base, ca: stores('default'),
    timeout: Math.min(timeout, 3000) }).catch(() => null);
  if (direct) direct.socket.destroy();
  try {
    const judged = Object.entries(clients(env, stores, platform))
      .filter(([id, client]) => only.includes(id) && !client.skip);
    const broken = new Set();
    let nodeRoute = null;
    for (const [id, client] of judged) {
      const code = client.broken ? 'BROKEN' : await verdict(client.ca);
      report.trusted[id] = !code;
      if (id === 'node' && direct) {
        report.trusted.node = !direct.certificate;
        if (Boolean(direct.certificate) !== Boolean(code)) {
          nodeRoute = direct.certificate ? 'refused' : 'trusted';
          continue;
        }
      }
      if (client.broken && !broken.has(client.broken)) add('fail', 'ca-file', client.broken);
      if (client.broken) broken.add(client.broken);
      else if (code) refused.push({ client, code });
    }
    const publicCode = connection.certificate;
    if (publicCode && !UNTRUSTED.has(publicCode)) {
      add('fail', 'certificate', `the certificate is not valid: ${publicCode}`,
        publicCode === 'CERT_HAS_EXPIRED' ? ['check the date and time of this computer first'] : []);
    } else {
      const signer = connection.chain.at(-1)?.issuer ?? 'unknown';
      if (publicCode) report.inspectedBy = signer;
      const lost = publicCode ? refused : [];
      const replaced = publicCode ? [] : refused;
      const trustFixes = async (variables) => {
        const inSystem = !(await verdict([...new Set([...stores('bundled'), ...stores('system')]
          .map((pem) => pem.trim()))]));
        if (inSystem) {
          return ['save the certificates this computer trusts: npx llm-netcheck --save-ca company-ca.pem',
            ...new Set(variables.map((variable) => `${variable}=/full/path/company-ca.pem`))];
        }
        return [known ? `ask IT for the root certificate "${signer}" and install it on this computer`
          : `get the root certificate "${signer}" from whoever runs the server, or make the server send its full chain`];
      };
      if (lost.length) {
        const names = lost.map(({ client }) => client.label).join('; ');
        add('fail', 'untrusted', `${known ? 'the connection is opened and re-signed by' : 'the certificate is signed by'} ` +
          `"${signer}", which is not trusted by: ${names}`,
        await trustFixes(lost.map(({ client }) => client.variable)));
      }
      if (nodeRoute === 'refused') {
        add('fail', 'node-route', `${ignoring(route.from)} and connects directly. There it gets ` +
          `another certificate, signed by "${direct.chain.at(-1)?.issuer ?? 'unknown'}", and refuses it: ${direct.certificate}`,
        [`to use the proxy, ${useProxy}`]);
      } else if (nodeRoute === 'trusted') {
        add('warn', 'node-route', `${ignoring(route.from)} and connects directly, which works. ` +
          `Node.js programs that do use the proxy refuse its certificate, signed by "${signer}"`,
        await trustFixes(['NODE_EXTRA_CA_CERTS']));
      }
      for (const { client } of replaced) {
        if (client.from === 'system') {
          add('fail', 'no-system-ca', `this computer does not trust "${signer}", a public authority, ` +
            `so this client refuses the host: ${client.label}`,
          ['install or update the system certificates (Debian, Ubuntu, Alpine: ca-certificates)']);
        } else {
          add('fail', 'ca-replaced', `${client.from} replaces the public certificates and does not cover ` +
            `this host, so this client refuses it: ${client.label}`,
          ['use a file that has both: npx llm-netcheck --save-ca company-ca.pem']);
        }
      }
      if (publicCode) {
        const strict = judged.map(([, client]) => client).filter((client) => client.strict);
        const trusted = [...stores('system'), ...strict.flatMap(({ ca }) => ca ?? [])];
        const defects = strict.length ? strictDefects(connection.chain.map(({ der }) => der), trusted) : [];
        if (defects.length) {
          const managed = platform === 'win32' || platform === 'darwin';
          add('warn', 'strict-python', 'Python 3.13 and newer refuse this certificate even when it is trusted: ' +
            `${defects.map(({ name, defect }) => `"${name}" has ${defect}`).join(', ')}. ` +
            `Affected: ${strict.map(({ label }) => label).join('; ')}`, [
            'lasting fix: ask IT for a corrected certificate',
            ...(managed ? ['openai 2.47+ and anthropic 1.0+ are not affected while SSL_CERT_FILE is unset',
              'other Python programs: pip install truststore, then truststore.inject_into_ssl()'] : []),
            'or keep verification and drop only the strict rules: context = ssl.create_default_context(); ' +
              'context.verify_flags &= ~ssl.VERIFY_X509_STRICT']);
        }
      }
    }
  } catch (error) {
    add('warn', 'unstable', `the connection worked once and then failed: ${error.message}`);
  }

  if (ignores && !direct) {
    add('warn', 'node-proxy', `${ignoring(route.from)}, and there is no direct way out`,
      [`${useProxy}. Some programs read the proxy themselves`]);
  }
  return report;
}
