import { readFileSync } from 'node:fs';
import { getCACertificates } from 'node:tls';

const unique = (certificates) => [...new Set(certificates.map((pem) => pem.trim()))];

function fromFile(variable, path) {
  try {
    const found = readFileSync(path, 'utf8')
      .match(/-----BEGIN (TRUSTED )?CERTIFICATE-----[\s\S]+?-----END (TRUSTED )?CERTIFICATE-----/g);
    if (found) return { from: variable, ca: unique(found) };
    return { from: variable, broken: `${variable} has no certificates in it: ${path}` };
  } catch (error) {
    // OpenSSL also takes a directory of hashed names, which we do not follow.
    if (error.code === 'EISDIR') return { from: variable, skip: true };
    return { from: variable, broken: `${variable} points to a file that cannot be read: ${path}` };
  }
}

export const CLIENTS = ['node', 'httpx2', 'httpx', 'requests'];

/**
 * Which certificates each kind of client trusts, given these environment variables. `variable` is
 * the one that adds a certificate, `strict` says that Python 3.13+ checks the chain strictly.
 */
export function clients(env = process.env, stores = getCACertificates, platform = process.platform) {
  const managed = platform === 'win32' || platform === 'darwin';
  const bundled = unique(stores('bundled'));
  const system = unique(stores('system'));
  const pick = (variables, otherwise) => {
    const variable = variables.find((name) => env[name]);
    return variable ? fromFile(variable, env[variable]) : otherwise;
  };
  const builtIn = { from: 'built-in', ca: bundled };
  // Windows and macOS verify by themselves, and fetch public authorities when they need them.
  const computer = { from: 'system', ca: managed ? unique([...bundled, ...system]) : system };
  return {
    node: { label: 'Node.js', variable: 'NODE_EXTRA_CA_CERTS', from: 'built-in',
      ca: unique(stores('default')) },
    httpx2: { label: 'Python openai 2.47+ and anthropic 1.0+ (httpx2)', variable: 'SSL_CERT_FILE',
      strict: !managed || Boolean(env.SSL_CERT_FILE), ...pick(['SSL_CERT_FILE'], computer) },
    httpx: { label: 'Python httpx, older openai and anthropic', variable: 'SSL_CERT_FILE',
      strict: true, ...pick(['SSL_CERT_FILE'], builtIn) },
    requests: { label: 'Python requests', variable: 'REQUESTS_CA_BUNDLE', strict: true,
      ...pick(['REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE'], builtIn) },
  };
}

/** Public authorities plus those the operating system trusts, as one PEM file. */
export function bundle(stores = getCACertificates) {
  return `${unique([...stores('bundled'), ...stores('system')]).join('\n')}\n`;
}
