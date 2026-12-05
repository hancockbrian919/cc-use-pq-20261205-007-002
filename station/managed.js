import { createHash } from 'node:crypto';
import { check, id, integer, MAX_MILLIS } from '../policy/shape.js';
import { verifyLease } from '../policy/document.js';
import { adjudicate } from '../policy/lease.js';
import {
  noticeRows, openTerminal, recordUse, rememberObservation, retract, retracted,
} from './terminal.js';

function fingerprint(key) {
  return createHash('sha256').update(key.export({ format: 'der', type: 'spki' })).digest('hex');
}

function material(row) {
  return row && {
    id: row.id, station: row.station, revision: row.revision, profile: row.profile,
    name: row.name, observedAt: row.observed_at, addresses: JSON.parse(row.addresses),
    ttl: row.ttl,
  };
}

// A name/revision may hold more than one observed address set; use is judged
// per observation, and a retracted observation stays retracted even if the
// same name is learned again with the same addresses.
function readOne(q, key) {
  const rows = q.all(`SELECT * FROM observations
    WHERE station = ? AND revision = ? AND profile = ? AND name = ?`,
  key.station, key.revision, key.profile, key.name);
  check(rows.length <= 1, 'observation_ambiguous',
    'Several cached address sets match; supply the observation id');
  return material(rows[0]);
}

function readById(q, id) {
  return material(q.get('SELECT * FROM observations WHERE id = ?', id));
}

function relevant(notices, held) {
  return notices.filter((entry) => {
    const suspension = entry.document.suspends.some((item) =>
      item.profile === held.profile && item.name === held.name);
    const replacement = entry.document.replacement &&
      entry.document.replacement.profile === held.profile &&
      entry.document.replacement.name === held.name;
    return suspension || replacement;
  });
}

function describe(entry) {
  return {
    serial: entry.serial, digest: entry.digest, receivedAt: entry.receivedAt,
    baseSerial: entry.document.baseSerial, suspends: entry.document.suspends,
    replacement: entry.document.replacement,
  };
}

// A terminal may never move its local clock backwards to re-enable a cache
// entry or to argue that a suspension came "later". The durable high-water
// mark of every observation and use attempt is the floor for the next check.
function since(q) {
  const use = q.get('SELECT at FROM uses ORDER BY id DESC LIMIT 1');
  const observed = q.get('SELECT max(observed_at) AS at FROM observations');
  return Math.max(use?.at ?? 0, observed?.at ?? 0);
}

// A managed navigation terminal held by the venue. It has its own durable
// cache and its own pinned signer; it does not resolve names on behalf of
// ordinary clients and it never writes to the station.
export function openManagedTerminal({ database, name, station, key, clock = Date.now }) {
  const q = openTerminal(database, station);
  const identity = { name: id(name, 'terminal name'), station: id(station, 'station name') };
  const signer = fingerprint(key);
  let shifted;
  q.run('UPDATE terminal SET name = ?, signer = ? WHERE singleton = 1', identity.name, signer);
  const now = () => integer(shifted ?? clock(), 1, MAX_MILLIS, 'terminal clock');

  function judge(held, at) {
    if (at < since(q)) {
      return { usable: false, reason: 'clock-regression', stopsAt: null,
        until: null, suspendedBy: [], replacement: null };
    }
    const notices = relevant(noticeRows(q, identity.station), held);
    return adjudicate({
      serial: held.revision, profile: held.profile, name: held.name,
      addresses: held.addresses, observedAt: held.observedAt, ttl: held.ttl,
      leases: notices.map((entry) => ({ document: entry.document })), at,
    });
  }

  function remember(entry) {
    check(entry?.station === identity.station, 'wrong_station', 'Observation came from another station');
    check(entry.admissible === true, 'not-observed', 'Only an answer may enter the terminal cache');
    check(Number.isSafeInteger(entry.ttl) && entry.ttl > 0, 'invalid_ttl',
      'An observation needs a positive TTL');
    check(entry.observedAt <= now(), 'clock_regression', 'Observation time is in the future');
    const observation = {
      station: entry.station, revision: integer(entry.revision, 1, Number.MAX_SAFE_INTEGER, 'revision'),
      profile: id(entry.profile, 'profile'), name: entry.name,
      observedAt: entry.observedAt, ttl: entry.ttl,
      addresses: checkAddresses(entry.addresses),
    };
    const stored = rememberObservation(q, observation,
      (held) => !retracted(q, held));
    return { ...readById(q, stored.id), replaced: stored.replaced };
  }

  // Judge a newly attempted use of an already cached address against the
  // basis the terminal actually holds. This is called before the address is
  // opened; a terminal that has been told about a suspension cannot use the
  // cached entry again, regardless of restarts or a moved-back local clock.
  function checkUse(request) {
    const at = now();
    const held = request.id ? readById(q, request.id) : readOne(q, request);
    check(held, 'cache_missing', 'The terminal holds no observation for that address set');
    const outcome = judge(held, at);
    if (!outcome.usable && outcome.reason === 'suspended') {
      for (const entry of outcome.suspendedBy) {
        retract(q, held.id, entry.lease, at);
      }
    }
    recordUse(q, at, held.id, outcome);
    return { ...outcome, observation: held, addresses: outcome.usable ? [...held.addresses] : [] };
  }

  function acceptNotice(raw) {
    const verified = verifyLease(raw, key, identity.station);
    check(verified.document.station === identity.station, 'wrong_station',
      'Notice belongs to another station');
    const at = now();
    return q.write(() => {
      const prior = q.get('SELECT * FROM leases WHERE serial = ?', verified.document.serial);
      if (prior) {
        check(prior.digest === verified.digest, 'notice_conflict',
          'Lease serial already refers to another notice');
        return { serial: prior.serial, digest: prior.digest, replicated: true };
      }
      q.run(`INSERT INTO leases(serial, station, digest, document, signature, received_at)
        VALUES (?, ?, ?, ?, ?, ?)`, verified.document.serial, identity.station,
      verified.digest, JSON.stringify(verified.document), verified.signature, at);
      const held = q.all('SELECT * FROM observations WHERE station = ?', identity.station);
      for (const row of held) {
        const observation = material(row);
        const outcome = adjudicate({
          serial: observation.revision, profile: observation.profile, name: observation.name,
          addresses: observation.addresses, observedAt: observation.observedAt,
          ttl: observation.ttl, leases: [{ document: verified.document }], at,
        });
        for (const entry of outcome.suspendedBy) {
          retract(q, observation.id, entry.lease, at);
        }
      }
      return { ...viewDocument(verified.document), digest: verified.digest, replicated: false };
    });
  }

  function basis(request) {
    const held = request.id ? readById(q, request.id) : readOne(q, request);
    check(held, 'cache_missing', 'The terminal holds no observation for that address set');
    const at = now();
    const notices = relevant(noticeRows(q, identity.station), held);
    return {
      terminal: identity.name, station: identity.station, signer, at,
      observation: held,
      retracted: retracted(q, held.id),
      outcome: judge(held, at),
      notices: notices.map(describe),
    };
  }

  function cached() {
    return q.all('SELECT * FROM observations ORDER BY id').map((row) => ({
      id: row.id, station: row.station, revision: row.revision, profile: row.profile,
      name: row.name, observedAt: row.observed_at, addresses: JSON.parse(row.addresses),
      ttl: row.ttl, retracted: retracted(q, row.id),
    }));
  }

  function received() {
    return noticeRows(q, identity.station).map(describe);
  }

  function uses() {
    return q.all('SELECT * FROM uses ORDER BY id').map((row) => ({
      id: row.id, at: row.at, observation: row.observation,
      usable: Boolean(row.usable), reason: row.reason, detail: JSON.parse(row.detail),
    }));
  }

  return {
    identity,
    setClock: (value) => { shifted = value; },
    remember, checkUse, acceptNotice, basis, cached, received, uses,
    close: () => q.close(),
  };
}

function checkAddresses(values) {
  check(Array.isArray(values) && values.length > 0, 'invalid_address',
    'An observation needs at least one address');
  return [...values];
}

function viewDocument(document) {
  return {
    serial: document.serial, station: document.station, baseSerial: document.baseSerial,
    baseDigest: document.baseDigest, issuedAt: document.issuedAt,
    suspends: document.suspends, replacement: document.replacement,
  };
}
