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

/** Which certificates each kind of client trusts, given these environment variables. */
export function clients(env = process.env, stores = getCACertificates) {
  const bundled = { from: 'built-in list', ca: unique(stores('bundled')) };
  const pick = (...variables) => {
    const variable = variables.find((name) => env[name]);
    return variable ? fromFile(variable, env[variable]) : bundled;
  };
  return {
    node: { label: 'Node.js', from: 'Node.js defaults', ca: unique(stores('default')) },
    httpx: { label: 'Python httpx (openai, anthropic)', ...pick('SSL_CERT_FILE') },
    requests: { label: 'Python requests', ...pick('REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE') },
  };
}

/** Public authorities plus those the operating system trusts, as one PEM file. */
export function bundle(stores = getCACertificates) {
  return `${unique([...stores('bundled'), ...stores('system')]).join('\n')}\n`;
}
