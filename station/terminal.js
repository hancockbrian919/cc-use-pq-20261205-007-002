import { DatabaseSync } from 'node:sqlite';
import { check } from '../policy/shape.js';

// The managed navigation terminal's own store. It is separate from the station
// database: a terminal keeps only what it actually observed, plus the signed
// basis it has received. Nothing here is authoritative for other terminals or
// for ordinary DNS clients.
const SCHEMA = `
CREATE TABLE IF NOT EXISTS terminal (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  station TEXT NOT NULL,
  name TEXT NOT NULL,
  signer TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS observations (
  id INTEGER PRIMARY KEY,
  station TEXT NOT NULL,
  revision INTEGER NOT NULL,
  profile TEXT NOT NULL,
  name TEXT NOT NULL,
  observed_at INTEGER NOT NULL,
  addresses TEXT NOT NULL,
  ttl INTEGER NOT NULL,
  UNIQUE(station, revision, profile, name, addresses)
) STRICT;
CREATE TABLE IF NOT EXISTS leases (
  serial INTEGER PRIMARY KEY,
  station TEXT NOT NULL,
  digest TEXT NOT NULL,
  document TEXT NOT NULL,
  signature TEXT NOT NULL,
  received_at INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS uses (
  id INTEGER PRIMARY KEY,
  at INTEGER NOT NULL,
  observation INTEGER NOT NULL REFERENCES observations(id),
  usable INTEGER NOT NULL,
  reason TEXT NOT NULL,
  detail TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS retractions (
  observation INTEGER NOT NULL REFERENCES observations(id),
  lease_serial INTEGER NOT NULL,
  at INTEGER NOT NULL,
  PRIMARY KEY(observation, lease_serial)
) STRICT;
`;

function transaction(db, work) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = work();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    try {
      db.exec('ROLLBACK');
    } catch (failure) {
      throw new AggregateError([error, failure], 'Rollback failed');
    }
    throw error;
  }
}

export function openTerminal(path, station) {
  const db = new DatabaseSync(path);
  try {
    db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;');
    db.exec(SCHEMA);
    const row = db.prepare('SELECT station, name, signer FROM terminal').get();
    if (!row) {
      db.prepare(`INSERT INTO terminal(singleton, station, name, signer) VALUES (1, ?, '', '')`)
        .run(station);
    } else {
      check(row.station === station, 'terminal_identity', 'Terminal belongs to another station');
    }
  } catch (error) {
    db.close();
    throw error;
  }
  const prepared = new Map();
  function statement(sql) {
    if (!prepared.has(sql)) {
      prepared.set(sql, db.prepare(sql));
    }
    return prepared.get(sql);
  }
  let open = true;
  return {
    close: () => {
      if (open) {
        open = false;
        db.close();
      }
    },
    write: (work) => transaction(db, work),
    read: (work) => {
      db.exec('BEGIN');
      try {
        return work();
      } finally {
        db.exec('COMMIT');
      }
    },
    get: (sql, ...values) => statement(sql).get(...values),
    all: (sql, ...values) => statement(sql).all(...values),
    run: (sql, ...values) => statement(sql).run(...values),
    station: () => statement('SELECT * FROM terminal').get(),
  };
}

// An observation is the terminal's record of one answer it received. It may be
// refreshed only while the same address set and the same revision are still
// allowed to be used; once a signed notice retracts it, the retraction is kept
// and a later "fresh" observation of the same address cannot silently clear it.
export function rememberObservation(q, observation, allowed) {
  return q.write(() => {
    const key = JSON.stringify(observation.addresses);
    const prior = q.get(`SELECT * FROM observations
      WHERE station = ? AND revision = ? AND profile = ? AND name = ? AND addresses = ?`,
    observation.station, observation.revision, observation.profile, observation.name, key);
    if (prior) {
      check(allowed(prior.id), 'observation_retracted',
        'This cached observation was retracted by a signed notice');
      q.run('UPDATE observations SET observed_at = ?, ttl = ? WHERE id = ?',
        observation.observedAt, observation.ttl, prior.id);
      return { id: prior.id, replaced: true };
    }
    const result = q.run(`INSERT INTO observations
      (station, revision, profile, name, observed_at, addresses, ttl)
      VALUES (?, ?, ?, ?, ?, ?, ?)`, observation.station, observation.revision,
    observation.profile, observation.name, observation.observedAt, key, observation.ttl);
    return { id: Number(result.lastInsertRowid), replaced: false };
  });
}

export function retract(q, observation, leaseSerial, at) {
  q.run(`INSERT INTO retractions(observation, lease_serial, at) VALUES (?, ?, ?)
    ON CONFLICT(observation, lease_serial) DO NOTHING`, observation, leaseSerial, at);
}

export function retracted(q, observation) {
  return Boolean(q.get('SELECT 1 AS hit FROM retractions WHERE observation = ?', observation));
}

export function noticeRows(q, station) {
  return q.all('SELECT * FROM leases WHERE station = ? ORDER BY serial', station).map((row) => ({
    serial: row.serial, digest: row.digest, receivedAt: row.received_at,
    document: JSON.parse(row.document), signature: row.signature,
  }));
}

export function recordUse(q, at, observation, outcome) {
  q.run('INSERT INTO uses(at, observation, usable, reason, detail) VALUES (?, ?, ?, ?, ?)',
    at, observation, outcome.usable ? 1 : 0, outcome.reason, JSON.stringify(outcome));
}
