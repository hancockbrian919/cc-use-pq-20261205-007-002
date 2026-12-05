import { check, integer, MAX_SERIAL, timestamp } from '../policy/shape.js';
import { leaseDigest, normalLease } from '../policy/document.js';
import { accept, describeNotices, loadNotices } from './emergency.js';

// Issue a notice body locally from the base revision this station actually
// holds. The returned body is what an operator signs; the station never holds
// the signing key itself.
export function draftNotice(q, identity, options, now) {
  timestamp(now, 'notice time');
  const baseSerial = integer(options.baseSerial, 1, MAX_SERIAL, 'baseSerial');
  const serial = integer(options.serial, 1, MAX_SERIAL, 'serial');
  return q.read(() => {
    const base = q.get('SELECT * FROM revisions WHERE serial = ?', baseSerial);
    check(base, 'revision_missing', 'Base revision was never issued');
    check(!q.get('SELECT * FROM notices WHERE serial = ?', serial),
      'notice_conflict', 'Lease serial is already used');
    const body = normalLease({
      version: 1, station: identity.name, serial, baseSerial, baseDigest: base.digest,
      issuedAt: now, suspends: options.suspends ?? [], replacement: options.replacement ?? null,
    });
    return { document: body, digest: leaseDigest(body) };
  });
}

export function publishNotice(q, identity, raw, now) {
  return accept(q, identity, raw, now);
}

export function listNotices(q, identity) {
  return describeNotices(q, identity);
}

export function currentNotices(q, identity) {
  return q.read(() => loadNotices(q, identity));
}


