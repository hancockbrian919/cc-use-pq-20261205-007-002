// Pure evaluation of signed emergency notices. No repository, clock or network
// access lives here, so the managed terminal and the station adjudicate the
// same way. A notice never withdraws a whole policy: it names the issued
// revision, the profile, the service, and the exact addresses that stop being
// eligible, plus at most one separately signed replacement record.

function suspensionsOf(leases, profile, name, addresses, revision) {
  const found = [];
  for (const lease of leases) {
    // An observation from the noticed revision or anything older is the
    // "older authorization" the notice is meant to stop. A later revision is
    // a new authorization and is not inferred to be suspended by this notice.
    if (revision > lease.document.baseSerial) {
      continue;
    }
    for (const entry of lease.document.suspends) {
      if (entry.profile === profile && entry.name === name &&
          addresses.some((address) => entry.addresses.includes(address))) {
        found.push({
          lease: lease.document.serial, baseSerial: lease.document.baseSerial,
          profile: entry.profile, service: entry.service, name: entry.name,
          addresses: [...entry.addresses], expectedTtl: entry.expectedTtl,
        });
      }
    }
  }
  return found;
}

function replacementFor(leases, profile, name, revision) {
  for (const lease of leases) {
    const entry = lease.document.replacement;
    if (entry && revision <= lease.document.baseSerial &&
        entry.profile === profile && entry.name === name) {
      return { lease: lease.document.serial, entry };
    }
  }
  return null;
}

// A cached address set may be reused only while every one of these holds:
// - the terminal actually observed it from this station and knows its TTL;
// - no held signed notice names that exact profile/name/address set for the
//   observed revision or an older one;
// - the local clock is not ahead of the durable basis the terminal recorded.
// The reported replacement is a separate later authorization and does not by
// itself widen or re-authorize the cached set.
export function adjudicate({ serial, profile, name, addresses, observedAt, ttl, leases, at }) {
  const stopsAt = observedAt + ttl * 1000;
  if (at >= stopsAt) {
    return { usable: false, reason: 'ttl-expired', stopsAt, until: null,
      suspendedBy: [], replacement: null };
  }
  const suspendedBy = suspensionsOf(leases, profile, name, addresses, serial);
  if (suspendedBy.length) {
    return { usable: false, reason: 'suspended', stopsAt, until: null,
      suspendedBy, replacement: null };
  }
  const replacement = replacementFor(leases, profile, name, serial);
  return {
    usable: true, reason: 'cached-eligible', stopsAt, until: null, suspendedBy: [],
    replacement: replacement && {
      lease: replacement.lease, addresses: [...replacement.entry.addresses],
      startsAt: replacement.entry.startsAt, endsAt: replacement.entry.endsAt,
      live: at >= replacement.entry.startsAt && at < replacement.entry.endsAt,
    },
  };
}
