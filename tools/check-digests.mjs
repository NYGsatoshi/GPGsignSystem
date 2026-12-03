// Independent positive-vector check using Node's JSON/UTF-8/crypto primitives.
// Input fixtures are also checked by the strict Python parser. This is not an
// untrusted-input parser, production signer, or cryptographic signature test.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const fixtures = resolve(root, 'contracts/fixtures');
function canonical(value) {
  if (value === null || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'string') {
    for (const char of value) {
      const cp = char.codePointAt(0);
      if (cp >= 0xd800 && cp <= 0xdfff) throw new Error('unpaired surrogate');
    }
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || Object.is(value, -0)) throw new Error('integer');
    return String(value);
  }
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (typeof value === 'object') {
    const keys = Object.keys(value).sort();
    if (keys.some(k => !/^[\x00-\x7f]*$/.test(k))) throw new Error('ASCII key');
    return '{' + keys.map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
  }
  throw new Error('unsupported value');
}
const catalog = JSON.parse(readFileSync(resolve(fixtures, 'digest-vectors.json'), 'utf8'));
const extra = ['effective-policy', 'configuration'].map(domain => ({
  name: domain + '-v1', document: domain + '-v1.json',
  canonical_document: domain + '-v1.canonical.json', domain,
  expected_digest: readFileSync(resolve(fixtures, domain + '-v1.digest.txt'), 'utf8').trim(),
}));
for (const vector of [...catalog.vectors, ...extra]) {
  const data = JSON.parse(readFileSync(resolve(fixtures, vector.document), 'utf8'));
  const bytes = Buffer.from(canonical(data), 'utf8');
  const expected = readFileSync(resolve(fixtures, vector.canonical_document));
  if (!bytes.equals(expected)) throw new Error(vector.name + ': canonical bytes differ');
  const digest = 'sha256:' + createHash('sha256')
    .update(Buffer.from('GPGsignSystem\0' + vector.domain + '\0v1\0', 'utf8'))
    .update(bytes).digest('hex');
  if (digest !== vector.expected_digest) throw new Error(vector.name + ': digest differs');
}
console.log(`Independent Node canonical/digest checks: ${catalog.vectors.length + extra.length} passed`);
