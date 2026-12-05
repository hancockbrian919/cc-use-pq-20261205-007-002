import { check } from '../policy/shape.js';
import { verifyLease } from '../policy/document.js';
import { recordNotice } from './repository.js';
import { verifyRevision } from './lifecycle.js';

// A notice may only target a revision this station actually issued and is
// still able to verify, and may only name profile/name/addresses that the
// base revision really published. This keeps the suspended scope exact:
// other profiles, other partitions and ordinary DNS clients are untouched.
export function noticeScope(verifiedBase, verifiedLease) {
  const { document } = verifiedLease;
  check(document.baseSerial === verifiedBase.document.serial,
    'notice_base_mismatch', 'Notice targets a different revision');
  check(document.baseDigest === verifiedBase.digest,
    'notice_base_mismatch', 'Notice targets a different revision digest');
  const entries = [];
  for (const entry of document.suspends) {
    const service = verifiedBase.document.records.find((record) =>
      record.profile === entry.profile && record.name === entry.name);
    check(service, 'notice_scope', 'Notice names a record the base revision never published');
    check(entry.addresses.every((address) => service.addresses.includes(address)),
      'notice_scope', 'Notice names addresses the base revision never published');
    entries.push(entry);
  }
  return entries;
}

export function verifyDetails(document) {
  return {
    serial: document.serial,
    baseSerial: document.baseSerial,
    baseDigest: document.baseDigest,
    issuedAt: document.issuedAt,
    suspends: document.suspends.map(({ profile, service, name, addresses, expectedTtl }) =>
      ({ profile, service, name, addresses, expectedTtl })),
    replacement: document.replacement,
  };
}

export function verifyStored(row, identity) {
  const verified = verifyLease(JSON.parse(row.signed), identity.key, identity.name);
  check(verified.digest === row.digest && verified.document.serial === row.serial,
    'notice_integrity', 'Stored notice differs from its signed digest');
  return verified;
}

export function accept(q, identity, raw, now) {
  check(raw?.document, 'invalid_shape', 'Notice needs a signed document');
  const verified = verifyLease(raw, identity.key, identity.name);
  return q.write(() => {
    const { document } = verified;
    const prior = q.get('SELECT * FROM notices WHERE serial = ?', document.serial);
    if (prior) {
      check(prior.digest === verified.digest, 'notice_conflict',
        'Lease serial already belongs to another notice');
      return { ...verifyDetails(JSON.parse(prior.signed).document), digest: prior.digest,
        replicated: true };
    }
    const base = q.get('SELECT * FROM revisions WHERE serial = ?', document.baseSerial);
    check(base, 'revision_missing', 'Notice targets a revision this station never issued');
    const verifiedBase = verifyRevision(base, identity);
    check(verifiedBase.digest === document.baseDigest,
      'notice_base_mismatch', 'Notice base digest differs from the issued revision');
    // The notice may arrive after cutover or after the base revision was
    // withdrawn; it only has to be issued no earlier than its own issue time
    // was recorded and later than the base revision existed.
    check(now >= document.issuedAt, 'clock_regression', 'Time precedes the notice issuance');
    check(document.issuedAt >= verifiedBase.document.notBefore &&
      document.issuedAt < verifiedBase.document.notAfter,
    'notice_scope', 'Notice must be issued while its base revision is effective');
    noticeScope(verifiedBase, verified);
    recordNotice(q, verified, document, now);
    return { ...verifyDetails(document), digest: verified.digest, replicated: false };
  });
}

export function describeNotices(q, identity) {
  return q.read(() => q.all('SELECT * FROM notices ORDER BY id').map((row) => {
    try {
      const verified = verifyStored(row, identity);
      return { ...verifyDetails(verified.document), digest: verified.digest, integrity: 'valid' };
    } catch {
      return { serial: row.serial, integrity: 'invalid', baseSerial: row.base_serial };
    }
  }));
}

// Only a valid notice that targets an issued and still verifiable base revision
// may affect current eligibility. The caller supplies the surrounding read
// transaction so this can be combined with other read-only state.
export function loadNotices(q, identity) {
  const rows = q.all(`SELECT * FROM notices
    WHERE base_serial IN (SELECT serial FROM revisions)
    ORDER BY id`);
  const documents = [];
  for (const row of rows) {
    const verified = verifyStored(row, identity);
    const base = q.get('SELECT * FROM revisions WHERE serial = ?', row.base_serial);
    check(base, 'revision_missing', 'Notice base revision is missing');
    noticeScope(verifyRevision(base, identity), verified);
    documents.push(verified.document);
  }
  return documents.map(verifyDetails);
}
