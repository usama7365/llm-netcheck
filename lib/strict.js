import { X509Certificate } from 'node:crypto';

const BASIC_CONSTRAINTS = '551d13';
const KEY_USAGE = '551d0f';
const SUBJECT_KEY = '551d0e';
const AUTHORITY_KEY = '551d23';

/** The DER values inside data[start..end], as { tag, start, end } of each content. */
function* values(data, start, end) {
  let at = start;
  while (at < end) {
    const tag = data[at];
    let length = data[at + 1];
    at += 2;
    if (length & 0x80) {
      const bytes = length & 0x7f;
      length = data.readUIntBE(at, bytes);
      at += bytes;
    }
    yield { tag, start: at, end: at + length };
    at += length;
  }
}

/** Extension id (hex) to whether it is marked critical. */
function extensions(der) {
  const inside = ({ start, end }) => [...values(der, start, end)];
  const [certificate] = values(der, 0, der.length);
  const [body] = inside(certificate);
  const holder = inside(body).find(({ tag }) => tag === 0xa3);
  const found = new Map();
  if (!holder) return found;
  for (const extension of inside(inside(holder)[0])) {
    const [id, second] = inside(extension);
    found.set(der.toString('hex', id.start, id.end), second.tag === 1 && der[second.start] !== 0);
  }
  return found;
}

/**
 * What Python 3.13+ refuses in a chain that is otherwise trusted. It turns on OpenSSL's strict
 * mode, which many company certificates do not pass. Returns [{ name, defect }].
 */
export function strictDefects(chain, trusted) {
  const certificates = chain.map((der) => new X509Certificate(der));
  const last = certificates.at(-1);
  if (!last.checkIssued(last)) {
    // Servers may leave the root out: take it from the trusted certificates.
    const root = trusted.map((pem) => new X509Certificate(pem))
      .find((candidate) => last.checkIssued(candidate) && last.verify(candidate.publicKey));
    if (root) certificates.push(root);
  }
  const defects = [];
  certificates.forEach((certificate, index) => {
    const found = extensions(certificate.raw);
    const name = /^CN=(.*)$/m.exec(certificate.subject)?.[1] ?? certificate.subject;
    const add = (defect) => defects.push({ name, defect });
    if (certificate.ca) {
      if (found.get(BASIC_CONSTRAINTS) === false) add('Basic Constraints that are not critical');
      if (!found.has(KEY_USAGE)) add('no Key Usage');
      if (!found.has(SUBJECT_KEY)) add('no Subject Key Identifier');
    }
    if (index + 1 < certificates.length && !found.has(AUTHORITY_KEY)) add('no Authority Key Identifier');
  });
  return defects;
}
