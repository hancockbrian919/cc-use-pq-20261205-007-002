// Emergency notices subtract exactly the addresses an issued revision actually
// published. They never close a profile, a zone, a station or a listener, and
// they never change what ordinary DNS clients receive: only the managed
// terminal feed, and the station's own re-advertisement of a suspended
// address, consult them. The original DNS resolution and the later managed-use
// decision are kept as two distinct facts.

// A notice targets the addresses an issued revision published. It governs
// answers from that revision and every older one: an older authorization of the
// same address must not outlive the emergency. A later revision is a new
// issuance that deliberately re-published the address, so it is not silently
// overridden by a notice about an older revision.
export function governs(notice, revision) {
  return notice.baseSerial >= revision;
}

export function suppressAnswers(notices, profile, name, addresses, revision) {
  const suspended = [];
  for (const document of notices) {
    if (!governs(document, revision)) {
      continue;
    }
    for (const entry of document.suspends) {
      if (entry.profile === profile && entry.name === name &&
          addresses.some((address) => entry.addresses.includes(address))) {
        suspended.push({ lease: document.serial, baseSerial: document.baseSerial,
          service: entry.service, profile: entry.profile, name: entry.name,
          addresses: [...entry.addresses], expectedTtl: entry.expectedTtl });
      }
    }
  }
  return suspended;
}

export function replacementAnswer(notices, profile, name, at, revision) {
  for (const document of notices) {
    const entry = document.replacement;
    if (governs(document, revision) && entry && entry.profile === profile &&
        entry.name === name && at >= entry.startsAt && at < entry.endsAt) {
      return { lease: document.serial, addresses: [...entry.addresses],
        ttl: Math.min(entry.ttl, Math.floor((entry.endsAt - at) / 1000)) };
    }
  }
  return null;
}

// The station never re-advertises a suspended address once it holds the signed
// notice, but it still answers other names, other profiles and other partitions
// normally. A suspended name falls back to its signed replacement if one is
// eligible, otherwise to an authoritative empty answer for that name only.
export function applyEmergency(decision, notices, profile, question, at, revision) {
  if (decision.reason !== 'answer') {
    return decision;
  }
  const suspended = suppressAnswers(notices, profile, question.name, decision.addresses, revision);
  if (!suspended.length) {
    const replacement = replacementAnswer(notices, profile, question.name, at, revision);
    return replacement
      ? { ...decision, addresses: replacement.addresses,
        ttl: Math.min(decision.ttl, replacement.ttl), replacement }
      : decision;
  }
  const remaining = decision.addresses.filter((address) =>
    !suspended.some((entry) => entry.addresses.includes(address)));
  const replacement = replacementAnswer(notices, profile, question.name, at, revision);
  if (replacement) {
    return { ...decision, addresses: replacement.addresses,
      ttl: Math.min(decision.ttl, replacement.ttl), replacement,
      suspendedBy: suspended.map((entry) => entry.lease) };
  }
  if (remaining.length) {
    return { ...decision, addresses: remaining, suspendedBy: suspended.map((entry) => entry.lease) };
  }
  return { reason: 'emergency-suspended', rcode: 3, authoritative: true,
    addresses: [], ttl: 0, suspendedBy: suspended.map((entry) => entry.lease) };
}
