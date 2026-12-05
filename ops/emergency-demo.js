import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ask } from '../dns/client.js';
import { openManagedTerminal } from '../station/managed.js';
import { createStation } from '../station/service.js';
import { signLease, signPolicy } from '../policy/document.js';
import { launchProfiles } from '../dns/transport.js';

// Scenario: one gallery station, one managed navigation terminal, one ordinary
// DNS client, a second unaffected station, and a short management-link outage.
// Time is synthetic so the TTL window and the replacement window are
// deterministic. The demo asserts and prints a receipt; nobody restarts a
// terminal to make the emergency take effect.

const START = 1_798_000_020_000;
const SCHEDULE = 'schedule.public.event.test';
const DISPLAY = 'display.staff.event.test';
const UNRELATED = 'board.public.event.test';
const NOTICE_ON = START + 12_000;
const NOTICE_SERIAL = 700;
const REPLACEMENT_ON = START + 40_000;
const FINISH = START + 300_000;

function scene(station, serial) {
  const address = serial === 1 ? '192.0.2.8' : '192.0.2.18';
  return {
    version: 1, station, serial,
    notBefore: START - 1000, notAfter: FINISH,
    profiles: [{ id: 'visitor', zones: ['public.event.test'] },
      { id: 'staff', zones: ['staff.event.test'] }],
    records: [
      { profile: 'visitor', name: SCHEDULE, ttl: 120, startsAt: START, endsAt: FINISH,
        addresses: [address] },
      { profile: 'staff', name: DISPLAY, ttl: 120, startsAt: START, endsAt: FINISH,
        addresses: ['192.0.2.40'] },
      { profile: 'visitor', name: UNRELATED, ttl: 120, startsAt: START, endsAt: FINISH,
        addresses: ['192.0.2.50'] },
    ],
  };
}

async function main() {
  const directory = mkdtempSync(join(tmpdir(), 'emergency-demo-'));
  const signing = generateKeyPairSync('ed25519');
  const databases = {
    gallery: join(directory, 'gallery.sqlite'),
    library: join(directory, 'library.sqlite'),
    terminal: join(directory, 'terminal.sqlite'),
  };
  const timeline = { at: START };
  const clock = () => timeline.at;
  let gallery;
  let library;
  let terminal;
  let network;
  try {
    gallery = createStation({ database: databases.gallery, name: 'gallery',
      key: signing.publicKey, clock });
    gallery.stage(signPolicy(scene('gallery', 1), signing.privateKey));
    gallery.activate({ serial: 1, expectedActive: null });
    library = createStation({ database: databases.library, name: 'library',
      key: signing.publicKey, clock: () => START });
    library.stage(signPolicy(scene('library', 1), signing.privateKey));
    library.activate({ serial: 1, expectedActive: null });

    network = await launchProfiles(gallery, [
      { profile: 'visitor', port: 0 }, { profile: 'staff', port: 0 },
    ]);
    const ports = Object.fromEntries(network.endpoints.map(({ profile, port }) => [profile, port]));

    terminal = openManagedTerminal({ database: databases.terminal, name: 'navigator',
      station: 'gallery', key: signing.publicKey, clock });

    // 1. Online. The terminal resolves the approved service once and keeps the
    //    exact revision, address set, TTL and observation time. A second,
    //    unrelated service is cached too.
    const firstQuery = await ask({ port: ports.visitor, name: SCHEDULE });
    assert.deepEqual(firstQuery.addresses, ['192.0.2.8']);
    terminal.remember({ station: 'gallery', revision: 1, profile: 'visitor',
      name: SCHEDULE, observedAt: timeline.at, addresses: firstQuery.addresses,
      ttl: firstQuery.ttl, admissible: true });
    const unrelated = await ask({ port: ports.visitor, name: UNRELATED });
    terminal.remember({ station: 'gallery', revision: 1, profile: 'visitor',
      name: UNRELATED, observedAt: timeline.at, addresses: unrelated.addresses,
      ttl: unrelated.ttl, admissible: true });
    const resolved = { address: firstQuery.addresses[0], ttl: firstQuery.ttl,
      revision: 1, observedAt: timeline.at };
    assert.equal(terminal.checkUse({ station: 'gallery', revision: 1,
      profile: 'visitor', name: SCHEDULE }).usable, true);

    // 2. Management link down. The operator issues a notice against the exact
    //    issued revision and hands it to the terminal in person. The station
    //    has not received it yet and does not know about the emergency.
    timeline.at = NOTICE_ON;
    const notice = signLease({
      version: 1, station: 'gallery', serial: NOTICE_SERIAL, baseSerial: 1,
      baseDigest: gallery.revision(1).digest, issuedAt: timeline.at,
      suspends: [{ profile: 'visitor', service: 'schedule', name: SCHEDULE,
        addresses: ['192.0.2.8'], expectedTtl: 120 }],
      replacement: { profile: 'visitor', name: SCHEDULE, addresses: ['192.0.2.90'],
        ttl: 60, startsAt: REPLACEMENT_ON, endsAt: START + 250_000 },
    }, signing.privateKey);
    assert.equal(gallery.notice.current().length, 0, 'station is offline for the notice');
    const linkDown = terminal.checkUse({ station: 'gallery', revision: 1,
      profile: 'visitor', name: SCHEDULE });
    assert.equal(linkDown.usable, true);
    terminal.acceptNotice(notice);
    const offlineDenied = terminal.checkUse({ station: 'gallery', revision: 1,
      profile: 'visitor', name: SCHEDULE });
    assert.equal(offlineDenied.usable, false);
    assert.equal(offlineDenied.reason, 'suspended');
    assert.deepEqual(offlineDenied.suspendedBy.map((entry) => entry.lease), [NOTICE_SERIAL]);
    assert.equal(offlineDenied.stopsAt, resolved.observedAt + resolved.ttl * 1000);
    // The unrelated cached service keeps its own window: one notice must not
    // disconnect the whole venue.
    const unaffectedUse = terminal.checkUse({ station: 'gallery', revision: 1,
      profile: 'visitor', name: UNRELATED });
    assert.equal(unaffectedUse.usable, true);
    assert.equal(unaffectedUse.stopsAt, START + 120_000);
    // Setting the local clock back cannot re-enable the suspended address.
    const beforeRollback = timeline.at;
    timeline.at = START + 1000;
    const rollback = terminal.checkUse({ station: 'gallery', revision: 1,
      profile: 'visitor', name: SCHEDULE });
    assert.equal(rollback.usable, false);
    assert.equal(rollback.reason, 'clock-regression');
    timeline.at = beforeRollback;

    // 3. Reconnect. The station receives the same notice and re-derives its
    //    exact scope from the revision it actually issued. Ordinary DNS clients
    //    keep the existing protocol and are not pushed a terminal's cache.
    timeline.at = NOTICE_ON + 2000;
    const published = gallery.notice.publish(notice);
    assert.equal(published.replicated, false);
    assert.deepEqual(gallery.notice.current().map((entry) => entry.serial), [NOTICE_SERIAL]);
    assert.deepEqual(published.suspends.map((entry) => [entry.profile, entry.service, entry.name]),
      [['visitor', 'schedule', SCHEDULE]]);
    assert.equal(gallery.status().active.serial, 1, 'a notice is not a withdrawal');
    const staffAnswer = await ask({ port: ports.staff, name: DISPLAY });
    assert.deepEqual(staffAnswer.addresses, ['192.0.2.40']);
    const unaffectedAnswer = await ask({ port: ports.visitor, name: UNRELATED });
    assert.deepEqual(unaffectedAnswer.addresses, ['192.0.2.50']);
    const suspendedAnswer = await ask({ port: ports.visitor, name: SCHEDULE });
    assert.deepEqual(suspendedAnswer.addresses, []);
    assert.equal(suspendedAnswer.authoritative, true);

    // 4. The terminal re-checks its cached basis against the exact scope it
    //    holds, then tries its old terminal state and the later authorized
    //    replacement as two separate things.
    const basis = terminal.basis({ station: 'gallery', revision: 1,
      profile: 'visitor', name: SCHEDULE });
    assert.equal(basis.outcome.usable, false);
    assert.equal(basis.outcome.reason, 'suspended');
    assert.equal(basis.notices[0].baseSerial, 1);
    assert.equal(basis.notices[0].suspends[0].service, 'schedule');
    assert.equal(basis.retracted, true);
    assert.equal(terminal.checkUse({ station: 'gallery', revision: 1,
      profile: 'visitor', name: SCHEDULE }).usable, false);

    timeline.at = REPLACEMENT_ON;
    const oldCache = terminal.checkUse({ station: 'gallery', revision: 1,
      profile: 'visitor', name: SCHEDULE });
    assert.equal(oldCache.usable, false, 'the cached old address is not the replacement');
    const replacementAnswer = await ask({ port: ports.visitor, name: SCHEDULE });
    assert.deepEqual(replacementAnswer.addresses, ['192.0.2.90']);
    assert.equal(replacementAnswer.ttl, 60);
    // The replacement is a new authorization for the same name only; the
    // unrelated service is unchanged and the other station is untouched.
    const stillUnaffected = await ask({ port: ports.visitor, name: UNRELATED });
    assert.deepEqual(stillUnaffected.addresses, ['192.0.2.50']);
    assert.deepEqual(library.notice.current(), []);
    assert.equal(library.status().active.serial, 1);
    assert.deepEqual(library.resolve('visitor',
      { name: SCHEDULE, type: 1, klass: 1 }, 'udp').addresses, ['192.0.2.8']);

    // 5. Restarting the terminal after the notice does not resurrect the
    //    suspended address. The audit still sees notices as facts, not as
    //    lifecycle events.
    const cachedBeforeRestart = terminal.cached();
    terminal.close();
    terminal = openManagedTerminal({ database: databases.terminal, name: 'navigator',
      station: 'gallery', key: signing.publicKey, clock });
    const afterRestart = terminal.checkUse({ station: 'gallery', revision: 1,
      profile: 'visitor', name: SCHEDULE });
    assert.equal(afterRestart.usable, false);
    assert.equal(afterRestart.reason, 'suspended');
    assert.equal(terminal.checkUse({ station: 'gallery', revision: 1,
      profile: 'visitor', name: UNRELATED }).usable, true);
    const cachedAfterRestart = terminal.cached();
    const audit = gallery.audit();
    assert.deepEqual(audit.issues, []);
    terminal.close();
    library.close();

    const receipt = {
      scenario: 'emergency-suspension-and-managed-cache',
      time: { started: START, noticeIssued: NOTICE_ON, replacementLive: REPLACEMENT_ON },
      originalResolution: resolved,
      cacheBeforeNotice: { usable: linkDown.usable, stopsAt: linkDown.stopsAt },
      noticeWhileOffline: {
        stationHadReceived: false,
        usable: offlineDenied.usable,
        reason: offlineDenied.reason,
        suspendedBy: offlineDenied.suspendedBy.map((entry) => entry.lease),
      },
      localClockRollback: { usable: rollback.usable, reason: rollback.reason },
      unrelatedCache: { usable: unaffectedUse.usable, stopsAt: unaffectedUse.stopsAt },
      noticeAfterReconnect: {
        serial: published.serial,
        baseSerial: published.baseSerial,
        scope: published.suspends,
        isWithdrawal: false,
        stationActiveSerial: gallery.status().active.serial,
      },
      ordinaryDns: { staffDisplay: staffAnswer.addresses,
        unaffected: unaffectedAnswer.addresses, suspended: suspendedAnswer.addresses },
      oldTerminalState: { usable: oldCache.usable, reason: oldCache.reason },
      replacement: { eligibleAt: REPLACEMENT_ON, addresses: replacementAnswer.addresses,
        ttl: replacementAnswer.ttl, unrelatedUnchanged: true },
      restartKeepsSuspension: { cachedBefore: cachedBeforeRestart.length,
        cachedAfter: cachedAfterRestart.length, reason: afterRestart.reason },
      otherStationUnaffected: true,
      audit: { consistent: audit.consistent, issues: audit.issues },
    };
    assert.equal(receipt.noticeWhileOffline.usable, false);
    assert.equal(receipt.oldTerminalState.usable, false);
    assert.equal(cachedBeforeRestart.length, cachedAfterRestart.length);
    console.log(JSON.stringify(receipt, null, 2));
  } finally {
    await network?.close();
    terminal?.close();
    gallery?.close();
    library?.close();
    rmSync(directory, { recursive: true, force: true });
  }
}

await main();
