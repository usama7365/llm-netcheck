import { spawnSync } from 'node:child_process';

const withScheme = (value) => (/^[a-z][a-z0-9+.-]*:\/\//i.test(value) ? value : `http://${value}`);

/** Does NO_PROXY exclude this host? Accepts "*", "host", ".suffix", "*.suffix" and "host:port". */
export function bypassed(host, port, list = '') {
  const name = host.toLowerCase();
  return list.toLowerCase().split(/[\s,]+/).filter(Boolean).some((entry) => {
    if (entry === '*') return true;
    const [, pattern, only] = /^(.*?)(?::(\d+))?$/.exec(entry);
    if (only && Number(only) !== port) return false;
    const suffix = pattern.replace(/^\*?\./, '');
    return name === suffix || name.endsWith(`.${suffix}`);
  });
}

/** The proxy that environment variables ask for, as { url, from }, or null. */
export function envProxy(host, port, env = process.env) {
  if (bypassed(host, port, env.no_proxy ?? env.NO_PROXY)) return null;
  for (const from of ['https_proxy', 'HTTPS_PROXY', 'all_proxy', 'ALL_PROXY']) {
    if (env[from]) return { url: new URL(withScheme(env[from])), from };
  }
  return null;
}

/** Does this Node.js version send its requests through the proxy when NODE_USE_ENV_PROXY=1 is set? */
export function readsProxy(version) {
  const [major, minor] = version.split('.').map(Number);
  return major >= 24 || (major === 22 && minor >= 21);
}

/** Read the output of `reg query` for the Internet Settings key. */
export function parseWindows(text) {
  const value = (name) => new RegExp(`^\\s*${name}\\s+REG_\\w+\\s+(.+?)\\s*$`, 'mi').exec(text)?.[1];
  const server = Number(value('ProxyEnable')) ? value('ProxyServer') : undefined;
  // Either "host:port" for everything, or "http=host:port;https=host:port".
  const single = server?.includes('=') ? /(?:^|;)https=([^;]+)/i.exec(server)?.[1] : server;
  return { url: single ? new URL(withScheme(single)) : null, pac: value('AutoConfigURL') ?? null };
}

/** Read the output of `scutil --proxy`. */
export function parseMac(text) {
  const value = (name) => new RegExp(`^\\s*${name} : (.+?)\\s*$`, 'm').exec(text)?.[1];
  const on = value('HTTPSEnable') === '1' && value('HTTPSProxy');
  return {
    url: on ? new URL(`http://${value('HTTPSProxy')}:${value('HTTPSPort') ?? 80}`) : null,
    pac: value('ProxyAutoConfigEnable') === '1' ? value('ProxyAutoConfigURLString') ?? null : null,
  };
}

/** The proxy that the operating system gives to browsers, but not to command line tools. */
export function systemProxy() {
  const read = (command, args) => spawnSync(command, args,
    { encoding: 'utf8', windowsHide: true, timeout: 5000 }).stdout ?? '';
  try {
    if (process.platform === 'win32') {
      return parseWindows(read('reg', ['query',
        'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings']));
    }
    if (process.platform === 'darwin') return parseMac(read('scutil', ['--proxy']));
  } catch {
    // An address we cannot parse is no help to anyone.
  }
  return { url: null, pac: null };
}

/** A proxy address that is safe to print. */
export const show = (url) => `${url.protocol}//${url.username ? '***@' : ''}${url.host}`;
