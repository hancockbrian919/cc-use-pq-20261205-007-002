import assert from 'assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { signLease, signPolicy } from '../policy/document.js';
import { adjudicate } from '../policy/lease.js';
import { openManagedTerminal } from '../station/managed.js';
import { createStation } from '../station/service.js';
import { BOARD, CHECKIN, lab, lease, NAME, policy, STAFF, START, VISITOR } from './sample.js';

const QUERY = { name: BOARD, type: 1, klass: 1 };

function publish(y, body) {
  return y.station.notice.publish(y.notice(body));
}

function body(y, serial, options = {}) {
  return { ...lease(serial, options),
    baseDigest: options.baseDigest ?? y.station.revision(1).digest };
}

function advance(y, delta) {
  y.time(START + delta);
}

test('notice suspension addresses only the named profile, service and addresses of the issued revision', (t) => {
  const y = lab(t);
  const withdrawal = publish(y, body(y, 40));
  assert.equal(withdrawal.serial, 40);
  assert.equal(withdrawal.baseSerial, 1);
  assert.equal(withdrawal.replicated, false);
  assert.equal(publish(y, body(y, 40)).replicated, true);
  const duplicate = body(y, 40);
  duplicate.replacement = { profile: VISITOR, name: BOARD, addresses: ['192.0.2.99'], ttl: 30,
    startsAt: START, endsAt: START + 60_000 };
  assert.throws(() => publish(y, duplicate), { code: 'notice_conflict' });

  const affected = y.station.resolve(VISITOR, QUERY, 'udp');
  assert.equal(affected.reason, 'emergency-suspended');
  assert.deepEqual(affected.addresses, []);
  assert.deepEqual(affected.suspendedBy, [40]);
  // The staff profile publishes the same name through different addresses,
  // and still answers; ordinary DNS queries keep the normal protocol.
  assert.deepEqual(y.station.resolve(STAFF, QUERY, 'udp').addresses, ['192.0.2.11']);
  assert.deepEqual(y.station.resolve(STAFF, { name: CHECKIN, type: 1, klass: 1 }, 'udp').addresses,
    ['192.0.2.15']);
  assert.ok(y.station.notice.list().every((entry) => entry.integrity === 'valid'));
  // A notice is not a withdrawal: the revision is still active and ordinary
  // queries from other names remain authoritative answers.
  assert.equal(y.station.status().active.serial, 1);
  assert.deepEqual(y.station.audit().issues, []);
});

test('a replacement address becomes eligible only inside its signed window and only for the named name', (t) => {
  const y = lab(t);
  const replacement = { profile: VISITOR, name: BOARD, addresses: ['192.0.2.30'], ttl: 20,
    startsAt: START + 3000, endsAt: START + 90_000 };
  publish(y, body(y, 41, { replacement }));
  assert.equal(y.station.resolve(VISITOR, QUERY, 'udp').reason, 'emergency-suspended');
  y.time(START + 3000);
  const served = y.station.resolve(VISITOR, QUERY, 'udp');
  assert.deepEqual(served.addresses, ['192.0.2.30']);
  assert.equal(served.reason, 'answer');
  assert.equal(served.ttl, 20);
  // Other profiles are untouched even when a replacement exists.
  assert.deepEqual(y.station.resolve(STAFF, QUERY, 'udp').addresses, ['192.0.2.11']);
  y.time(START + 90_000);
  assert.equal(y.station.resolve(VISITOR, QUERY, 'udp').reason, 'emergency-suspended');
});

test('a notice may not broaden its scope beyond the issued revision or move ahead of the station clock', (t) => {
  const y = lab(t);
  assert.throws(() => publish(y, { ...body(y, 42),
    suspends: [{ profile: VISITOR, service: 'schedule', name: BOARD,
      addresses: ['192.0.2.10', '192.0.2.99'], expectedTtl: 90 }] }), { code: 'notice_scope' });
  assert.throws(() => publish(y, body(y, 43, { issuedAt: START + 60_000 })),
    { code: 'clock_regression' });
  const foreign = body(y, 44);
  foreign.baseSerial = 99;
  assert.throws(() => publish(y, foreign), { code: 'revision_missing' });
  const wrongDigest = body(y, 45, { baseDigest: 'b'.repeat(64) });
  const signedWrong = signLease(wrongDigest, y.keys.privateKey);
  assert.throws(() => y.station.notice.publish(signedWrong), { code: 'notice_base_mismatch' });
  assert.throws(() => y.station.notice.publish({ document: body(y, 46, { issuedAt: START + 1 }),
    signature: 'x'.repeat(88) }), { code: 'invalid_encoding' });
});

test('the station keeps the original resolution separate from the later emergency decision', (t) => {
  const y = lab(t);
  publish(y, body(y, 47));
  const explanation = y.station.explain({ profile: VISITOR, name: BOARD, type: 1 });
  // `selection` describes the original resolution from the issued revision;
  // `response` is the live station answer. `emergency` records the later
  // availability decision without rewriting the original resolution.
  assert.deepEqual(explanation.selection.matchedZones, ['public.event.test']);
  assert.equal(explanation.selection.record.live, true);
  assert.deepEqual(explanation.response.addresses, []);
  assert.equal(explanation.response.code, 3);
  assert.equal(explanation.emergency.suspended, true);
  assert.deepEqual(explanation.emergency.suspendedBy, [47]);
  // A staged successor still previews without the suspended address being
  // silently re-permitted in the preview itself.
  y.station.stage(y.envelope(policy(2)));
  assert.equal(y.station.preview(START).candidateReady, true);
  assert.equal(y.station.status().active.serial, 1);
});

test('terminal cache reuse is denied by a held notice regardless of restart or local clock changes', (t) => {
  const y = lab(t);
  const root = mkdtempSync(join(tmpdir(), 'terminal-test-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  let time = START + 1;
  let terminal = openManagedTerminal({
    database: join(root, 'terminal.sqlite'), name: 'navigator', station: NAME,
    key: y.keys.publicKey, clock: () => time,
  });
  t.after(() => terminal.close());
  const observed = terminal.remember({
    station: NAME, revision: 1, profile: VISITOR, name: BOARD, observedAt: START,
    addresses: ['192.0.2.10'], ttl: 90, admissible: true,
  });
  assert.equal(observed.replaced, false);
  const request = { station: NAME, revision: 1, profile: VISITOR, name: BOARD };
  assert.equal(terminal.checkUse(request).usable, true);

  // The management link is down; the station issues a notice that the
  // terminal only receives in person, then the terminal restarts.
  const notice = y.notice({ ...lease(50), baseDigest: y.station.revision(1).digest });
  terminal.close();
  terminal = openManagedTerminal({
    database: join(root, 'terminal.sqlite'), name: 'navigator', station: NAME,
    key: y.keys.publicKey, clock: () => time,
  });
  assert.equal(terminal.checkUse(request).usable, true, 'before the notice arrives');
  terminal.acceptNotice(notice);
  time = START + 30_000;
  const denied = terminal.checkUse(request);
  assert.equal(denied.usable, false);
  assert.equal(denied.reason, 'suspended');
  assert.deepEqual(denied.suspendedBy.map((entry) => entry.lease), [50]);
  assert.equal(denied.stopsAt, START + 90_000);
  // Moving the local clock back cannot resurrect the entry.
  time = START + 1000;
  assert.equal(terminal.checkUse(request).reason, 'clock-regression');
  assert.equal(terminal.checkUse(request).usable, false);
});

test('an unrelated cached service remains usable to its own TTL while a suspension is in force', (t) => {
  const y = lab(t);
  publish(y, body(y, 51));
  const root = mkdtempSync(join(tmpdir(), 'terminal-test-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  let time = START + 1;
  const terminal = openManagedTerminal({
    database: join(root, 'terminal.sqlite'), name: 'navigator', station: NAME,
    key: y.keys.publicKey, clock: () => time,
  });
  t.after(() => terminal.close());
  terminal.acceptNotice(y.notice({ ...lease(51), baseDigest: y.station.revision(1).digest }));
  terminal.remember({ station: NAME, revision: 1, profile: VISITOR, name: BOARD,
    observedAt: START, addresses: ['192.0.2.10'], ttl: 90, admissible: true });
  terminal.remember({ station: NAME, revision: 1, profile: STAFF, name: CHECKIN,
    observedAt: START, addresses: ['192.0.2.15'], ttl: 90, admissible: true });
  const suspended = { station: NAME, revision: 1, profile: VISITOR, name: BOARD };
  const unaffected = { station: NAME, revision: 1, profile: STAFF, name: CHECKIN };
  time = START + 60_000;
  assert.equal(terminal.checkUse(suspended).reason, 'suspended');
  const other = terminal.checkUse(unaffected);
  assert.equal(other.usable, true);
  assert.equal(other.stopsAt, START + 90_000);
  const basis = terminal.basis(unaffected);
  assert.equal(basis.outcome.usable, true);
  assert.deepEqual(basis.notices, []);
  assert.equal(terminal.basis(suspended).notices[0].serial, 51);
  // Past the original TTL both stop, but for the ordinary expiration reason.
  time = START + 90_000;
  assert.equal(terminal.checkUse(unaffected).reason, 'ttl-expired');
});

test('the terminal does not infer that other partitions withdrew from a notice', (t) => {
  const y = lab(t);
  publish(y, body(y, 52));
  assert.deepEqual(y.station.resolve(VISITOR, { ...QUERY, name: 'missing.public.event.test' }, 'udp').reason,
    'name-unavailable');
  assert.equal(y.station.resolve(VISITOR, { ...QUERY, name: 'other.public.event.test' }, 'udp').rcode, 3);
  assert.deepEqual(y.station.notice.current().map((entry) => entry.serial), [52]);
  assert.deepEqual(y.station.notice.current()[0].suspends.map((entry) => entry.name), [BOARD]);
});

test('adjudication compares the exact observed address set, not just the name', () => {
  const held = { document: { serial: 9, suspends: [{
    profile: VISITOR, service: 'schedule', name: BOARD, addresses: ['192.0.2.10'], expectedTtl: 90,
  }], replacement: null } };
  assert.equal(adjudicate({ serial: 1, profile: VISITOR, name: BOARD,
    addresses: ['192.0.2.10'], observedAt: 0, ttl: 90, leases: [held], at: 1000 }).usable, false);
  assert.equal(adjudicate({ serial: 1, profile: VISITOR, name: BOARD,
    addresses: ['192.0.2.11'], observedAt: 0, ttl: 90, leases: [held], at: 1000 }).usable, true);
  assert.equal(adjudicate({ serial: 1, profile: STAFF, name: BOARD,
    addresses: ['192.0.2.10'], observedAt: 0, ttl: 90, leases: [held], at: 1000 }).usable, true);
});

test('a retracted cached address cannot be re-admitted by presenting it as a fresh observation', (t) => {
  const y = lab(t);
  const root = mkdtempSync(join(tmpdir(), 'terminal-test-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  let time = START + 1;
  const terminal = openManagedTerminal({
    database: join(root, 'terminal.sqlite'), name: 'navigator', station: NAME,
    key: y.keys.publicKey, clock: () => time,
  });
  t.after(() => terminal.close());
  const request = { station: NAME, revision: 1, profile: VISITOR, name: BOARD };
  terminal.remember({ station: NAME, revision: 1, profile: VISITOR, name: BOARD,
    observedAt: START, addresses: ['192.0.2.10'], ttl: 90, admissible: true });
  terminal.acceptNotice(y.notice({ ...lease(60), baseDigest: y.station.revision(1).digest }));
  const denied = terminal.checkUse(request);
  assert.equal(denied.reason, 'suspended');
  assert.equal(terminal.cached()[0].retracted, true);
  // The station is still emitting the old address to ordinary clients (the
  // notice is independent of the DNS protocol); a terminal that re-learns it
  // must not treat that as a new authorization.
  time = START + 1000;
  assert.throws(() => terminal.remember({ station: NAME, revision: 1, profile: VISITOR,
    name: BOARD, observedAt: START + 1000, addresses: ['192.0.2.10'], ttl: 90,
    admissible: true }), { code: 'observation_retracted' });
  // A genuinely new address from a later revision is a distinct observation
  // and is so marked, but it is not judged to be the replacement either.
  terminal.remember({ station: NAME, revision: 2, profile: VISITOR, name: BOARD,
    observedAt: START + 1000, addresses: ['192.0.2.70'], ttl: 40, admissible: true });
  assert.equal(terminal.cached().length, 2);
  assert.equal(terminal.cached().find((entry) => entry.revision === 1).retracted, true);
});

test('a notice binds to the revision and addresses it names, not to a later replacement record', (t) => {
  const y = lab(t);
  const replacement = { profile: VISITOR, name: BOARD, addresses: ['192.0.2.31'], ttl: 30,
    startsAt: START, endsAt: START + 80_000 };
  publish(y, body(y, 61, { replacement }));
  const root = mkdtempSync(join(tmpdir(), 'terminal-test-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  let time = START + 1;
  const keys = y.keys;
  const terminal = openManagedTerminal({
    database: join(root, 'terminal.sqlite'), name: 'navigator', station: NAME,
    key: keys.publicKey, clock: () => time,
  });
  t.after(() => terminal.close());
  terminal.acceptNotice(y.notice({ ...lease(61, { replacement }),
    baseDigest: y.station.revision(1).digest }));
  terminal.remember({ station: NAME, revision: 1, profile: VISITOR, name: BOARD,
    observedAt: START, addresses: ['192.0.2.10'], ttl: 90, admissible: true });
  const use = terminal.basis({ station: NAME, revision: 1, profile: VISITOR, name: BOARD });
  assert.equal(use.outcome.reason, 'suspended');
  assert.equal(use.outcome.replacement, null);
  assert.equal(use.notices[0].replacement.addresses[0], '192.0.2.31');
  // Only the replacement address as served by the station is usable; the
  // terminal has to observe it separately and it is not the cached set.
  assert.deepEqual(y.station.resolve(VISITOR, QUERY, 'udp').addresses, ['192.0.2.31']);
  time = START + 20_000;
  terminal.remember({ station: NAME, revision: 1, profile: VISITOR, name: BOARD,
    observedAt: time, addresses: ['192.0.2.31'], ttl: 30, admissible: true });
  assert.equal(terminal.checkUse({ station: NAME, revision: 1, profile: VISITOR,
    name: BOARD, id: 1 }).usable, false);
  const fresh = terminal.checkUse({ station: NAME, revision: 1, profile: VISITOR, name: BOARD,
    id: 2 });
  assert.equal(fresh.usable, true);
  assert.equal(fresh.reason, 'cached-eligible');
});

test('a notice governs its own and older revisions but not a later one that deliberately republishes', (t) => {
  const y = lab(t);
  publish(y, body(y, 62));
  // Revision 3 is staged and activated after the notice; it deliberately
  // publishes the same address again as a new authorization.
  const next = policy(3);
  y.station.stage(y.envelope(next));
  y.station.activate({ serial: 3, expectedActive: 1 });
  // The station still holds the notice about revision 1, so it must not
  // advertise the old address from revision 3 as if the notice never existed.
  // The notice's base revision is older than the active one, so the station
  // treats revision 3 as a new issuance.
  assert.deepEqual(y.station.resolve(VISITOR, QUERY, 'udp').addresses, ['192.0.2.20']);
  assert.equal(y.station.notice.current()[0].baseSerial, 1);
  // A terminal holding the pre-notice observation from revision 1 is denied,
  // while a new observation from revision 3 is judged separately.
  const root = mkdtempSync(join(tmpdir(), 'terminal-test-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  let time = START + 100;
  const terminal = openManagedTerminal({
    database: join(root, 'terminal.sqlite'), name: 'navigator', station: NAME,
    key: y.keys.publicKey, clock: () => time,
  });
  t.after(() => terminal.close());
  terminal.acceptNotice(y.notice({ ...lease(62), baseDigest: y.station.revision(1).digest }));
  terminal.remember({ station: NAME, revision: 1, profile: VISITOR, name: BOARD,
    observedAt: START, addresses: ['192.0.2.10'], ttl: 90, admissible: true });
  terminal.remember({ station: NAME, revision: 3, profile: VISITOR, name: BOARD,
    observedAt: START + 100, addresses: ['192.0.2.20'], ttl: 90, admissible: true });
  assert.equal(terminal.checkUse({ station: NAME, revision: 1, profile: VISITOR,
    name: BOARD }).reason, 'suspended');
  assert.equal(terminal.checkUse({ station: NAME, revision: 3, profile: VISITOR,
    name: BOARD }).usable, true);
});
