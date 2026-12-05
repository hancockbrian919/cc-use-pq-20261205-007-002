import { createHash, sign, verify } from 'node:crypto';
import {
  addressSet, check, digest, fields, fixedBase64, hostname, id, integer, inZone, items,
  MAX_SERIAL, sortedUnique, timestamp,
} from './shape.js';

const DOMAIN = 'exhibit-station.policy.v1';
const MINUTE = 60_000;
const MAX_WINDOW = 14 * 24 * 60 * MINUTE;
const PROTECTED_ZONE = 'event.test';

export function hash(data) {
  return createHash('sha256').update(data).digest('hex');
}

function profile(raw) {
  fields(raw, ['id', 'zones'], 'profile');
  const zones = sortedUnique(items(raw.zones, 12, 'zones').map((zone) => {
    const name = hostname(zone, 'zone');
    check(inZone(name, PROTECTED_ZONE), 'invalid_zone', 'Profiles belong to event.test');
    return name;
  }), (zone) => zone, 'zones');
  check(zones.length > 0, 'empty_zones', 'A profile needs at least one zone');
  return { id: id(raw.id, 'profile id'), zones };
}

function record(raw) {
  fields(raw, ['name', 'profile', 'ttl', 'addresses', 'startsAt', 'endsAt'], 'record');
  const startsAt = timestamp(raw.startsAt, 'record startsAt');
  const endsAt = timestamp(raw.endsAt, 'record endsAt');
  check(endsAt > startsAt, 'invalid_window', 'Record window must be positive');
  const addresses = addressSet(raw.addresses, 'addresses');
  return {
    name: hostname(raw.name, 'record name'), profile: id(raw.profile, 'record profile'),
    ttl: integer(raw.ttl, 1, 300, 'record ttl'), addresses, startsAt, endsAt,
  };
}

export function normalDocument(raw) {
  fields(raw, ['version', 'station', 'serial', 'notBefore', 'notAfter', 'profiles', 'records'], 'policy');
  check(raw.version === 1, 'invalid_version', 'Expected policy format 1');
  const notBefore = timestamp(raw.notBefore, 'notBefore');
  const notAfter = timestamp(raw.notAfter, 'notAfter');
  check(notAfter > notBefore && notAfter - notBefore <= MAX_WINDOW, 'invalid_window', 'Invalid policy window');
  const profiles = sortedUnique(items(raw.profiles, 32, 'profiles').map(profile), (entry) => entry.id, 'profiles');
  check(profiles.length > 0, 'empty_profiles', 'A policy needs at least one profile');
  const byId = new Map(profiles.map((entry) => [entry.id, entry]));
  const records = sortedUnique(items(raw.records, 1024, 'records').map(record),
    (entry) => entry.profile + '/' + entry.name, 'records');
  for (const entry of records) {
    const registered = byId.get(entry.profile);
    check(registered?.zones.some((zone) => inZone(entry.name, zone)), 'record_out_of_zone',
      'Record name does not belong to its profile');
    check(entry.startsAt >= notBefore && entry.endsAt <= notAfter, 'record_out_of_window',
      'Record window extends outside the policy');
  }
  return {
    version: 1, station: id(raw.station, 'station'), serial: integer(raw.serial, 1, MAX_SERIAL, 'serial'),
    notBefore, notAfter, profiles, records,
  };
}

function signedBytes(document) {
  return Buffer.from(JSON.stringify([DOMAIN, document]));
}

function keyType(key, type) {
  check(key?.asymmetricKeyType === 'ed25519' && key?.type === type,
    'invalid_key', `Policy key must be an Ed25519 ${type} key`);
}

export function signPolicy(raw, key) {
  keyType(key, 'private');
  const document = normalDocument(raw);
  return { document, signature: sign(null, signedBytes(document), key).toString('base64') };
}

export function verifyPolicy(raw, key, station) {
  keyType(key, 'public');
  fields(raw, ['document', 'signature'], 'signed policy');
  const document = normalDocument(raw.document);
  check(document.station === station, 'wrong_station', 'Policy belongs to another station');
  const signature = fixedBase64(raw.signature, 64, 'signature');
  const bytes = signedBytes(document);
  check(verify(null, bytes, key, signature), 'bad_signature', 'Policy signature failed verification');
  return { document, signature: raw.signature, digest: hash(bytes) };
}

export function keyFingerprint(key) {
  keyType(key, 'public');
  return hash(key.export({ format: 'der', type: 'spki' }));
}

const LEASE_DOMAIN = 'exhibit-station.lease.v1';
const MAX_SUSPENSIONS = 256;

export function suspension(raw) {
  fields(raw, ['profile', 'service', 'name', 'addresses', 'expectedTtl'], 'suspension');
  return {
    profile: id(raw.profile, 'suspension profile'),
    service: id(raw.service, 'suspension service'),
    name: hostname(raw.name, 'suspension name'),
    addresses: addressSet(raw.addresses, 'suspension addresses'),
    expectedTtl: integer(raw.expectedTtl, 1, 300, 'suspension expectedTtl'),
  };
}

export function normalLease(raw) {
  fields(raw, ['version', 'station', 'serial', 'baseSerial', 'baseDigest', 'issuedAt',
    'suspends', 'replacement'], 'lease');
  check(raw.version === 1, 'invalid_version', 'Expected emergency lease format 1');
  const serial = integer(raw.serial, 1, MAX_SERIAL, 'lease serial');
  const baseSerial = integer(raw.baseSerial, 1, MAX_SERIAL, 'baseSerial');
  const suspends = sortedUnique(items(raw.suspends, MAX_SUSPENSIONS, 'suspends').map(suspension),
    (entry) => entry.profile + '/' + entry.name, 'suspends');
  check(suspends.length > 0, 'empty_suspensions', 'An emergency lease must suspend something');
  const replacement = raw.replacement === null ? null : (
    fields(raw.replacement, ['profile', 'name', 'addresses', 'ttl', 'startsAt', 'endsAt'],
      'lease replacement'), {
      profile: id(raw.replacement.profile, 'replacement profile'),
      name: hostname(raw.replacement.name, 'replacement name'),
      addresses: addressSet(raw.replacement.addresses, 'replacement addresses'),
      ttl: integer(raw.replacement.ttl, 1, 300, 'replacement ttl'),
      startsAt: timestamp(raw.replacement.startsAt, 'replacement startsAt'),
      endsAt: timestamp(raw.replacement.endsAt, 'replacement endsAt'),
    });
  if (replacement !== null) {
    check(replacement.endsAt > replacement.startsAt, 'invalid_window',
      'Replacement window must be positive');
  }
  const issuedAt = timestamp(raw.issuedAt, 'issuedAt');
  return {
    version: 1,
    station: id(raw.station, 'lease station'),
    serial,
    baseSerial,
    baseDigest: digest(raw.baseDigest, 'baseDigest'),
    issuedAt,
    suspends,
    replacement: replacement && {
      ...replacement,
      startsAt: Math.max(issuedAt, replacement.startsAt),
    },
  };
}

export function signLease(raw, key) {
  const body = normalLease(raw);
  return { document: body, signature: sign(null, sealBytes(body), key).toString('base64') };
}

export function verifyLease(raw, key, station) {
  fields(raw, ['document', 'signature'], 'signed emergency lease');
  const document = normalLease(raw.document);
  check(document.station === station, 'wrong_station', 'Emergency lease belongs to another station');
  const signature = fixedBase64(raw.signature, 64, 'signature');
  const bytes = sealBytes(document);
  check(verify(null, bytes, key, signature), 'bad_signature', 'Emergency lease signature failed verification');
  return { document, signature: raw.signature, digest: hash(bytes) };
}

function sealBytes(document) {
  return Buffer.from(JSON.stringify([LEASE_DOMAIN, document]));
}

export function leaseDigest(document) {
  return hash(sealBytes(document));
}
