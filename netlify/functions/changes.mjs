// Resident-agent change detection + monthly proof (phase 1).
// Pure functions: diff two inventories, aggregate honest 30-day proof.
// No update-applied claims are ever derived here — only observed facts.
import { randomBytes } from "node:crypto";

export const EVENT_CAP = 100;
export const SCAN_HISTORY_CAP = 60;
// A device seen before, missing for a scan or two, then back is a
// returning known device (phone left/returned, TV slept), not a new
// intruder: it must not re-alert as unacknowledged new-device. Known
// identities are remembered for this window; absent longer than that,
// a return alerts again (it may genuinely be a different situation).
export const KNOWN_IDENTITY_DAYS = 30;
export const KNOWN_IDENTITY_CAP = 1000;

const normMac = (v) => String(v || "").trim().toLowerCase().replace(/[^0-9a-f]/g, "");
export function deviceIdentity(d) {
  const mac = normMac(d?.mac);
  if (mac.length >= 12) return "mac:" + mac;
  const ip = String(d?.ip || d?.address || "").trim();
  const name = String(d?.friendly_name || d?.name || d?.hostname || "").trim().toLowerCase();
  return "ipname:" + ip + "|" + name;
}
const displayName = (d) =>
  String(d?.friendly_name || d?.name || d?.hostname || d?.model || "Device").slice(0, 120);
const firmwareOf = (d) => String(d?.firmware || d?.firmwareVersion || "").trim();
const eventId = () => randomBytes(9).toString("base64url");

// In-process known-identity registry, keyed by scope (the API passes
// the home code, so one home's devices never suppress another home's
// new-device alert). This is a debounce aid only: the authoritative
// history is the per-home knownIdentities the API persists and passes
// in, because serverless instances do not share memory. Entries
// expire after KNOWN_IDENTITY_DAYS and the registry is size-capped.
// A monotonic call sequence (not just timestamps) distinguishes
// "seen in an earlier scan" from "first seen in this scan" even when
// two scans land in the same millisecond.
const registry = new Map(); // scope -> Map(identity -> { seen, seq })
const REGISTRY_CAP = 10000;
let diffSeq = 0;
function registryReturning(scope, nowMs, callSeq) {
  const bucket = registry.get(scope);
  if (!bucket) return new Set();
  const cutoff = nowMs - KNOWN_IDENTITY_DAYS * 86400000;
  const out = new Set();
  for (const [identity, entry] of bucket) {
    if (entry.seen < cutoff) bucket.delete(identity);
    else if (entry.seq < callSeq) out.add(identity);
  }
  if (!bucket.size) registry.delete(scope);
  return out;
}
function registryRecord(scope, identities, nowMs, callSeq) {
  let bucket = registry.get(scope);
  if (!bucket) { bucket = new Map(); registry.set(scope, bucket); }
  for (const identity of identities) bucket.set(identity, { seen: nowMs, seq: callSeq });
  // Bound memory: drop oldest entries past the cap.
  let total = 0;
  for (const b of registry.values()) total += b.size;
  if (total > REGISTRY_CAP) {
    for (const [s, b] of registry) {
      for (const identity of b.keys()) {
        if (total <= REGISTRY_CAP) break;
        b.delete(identity); total--;
      }
      if (!b.size) registry.delete(s);
      if (total <= REGISTRY_CAP) break;
    }
  }
}

// Persisted known-identity history helpers (API stores this on the
// home record). Shape: [{ identity, lastSeen }] newest last, capped,
// entries older than the window pruned.
const validKnownEntry = (e, nowMs, cutoff) => {
  // Only dated object entries count: a bare string has no last-seen
  // proof and previously refreshed itself forever, suppressing
  // new-device alerts indefinitely; a future lastSeen did the same
  // until that date arrived (QA pass 6). Fail visible: one re-alert.
  const identity = e && typeof e === "object" ? e.identity : null;
  const seen = e && typeof e === "object" ? Date.parse(e.lastSeen || "") : NaN;
  if (typeof identity !== "string" || !identity || identity.length > 320) return null;
  if (!Number.isFinite(seen) || seen < cutoff || seen > nowMs + 86400000) return null;
  return [identity, seen];
};
export function mergeKnownIdentities(existing, devices, now = new Date()) {
  const nowMs = now instanceof Date ? now.getTime() : Number(now);
  const cutoff = nowMs - KNOWN_IDENTITY_DAYS * 86400000;
  const map = new Map();
  for (const e of Array.isArray(existing) ? existing : []) {
    const valid = validKnownEntry(e, nowMs, cutoff);
    if (valid) map.set(valid[0], valid[1]);
  }
  for (const d of devices || []) map.set(deviceIdentity(d), nowMs);
  return [...map.entries()]
    .sort((a, b) => a[1] - b[1])
    .slice(-KNOWN_IDENTITY_CAP)
    .map(([identity, seen]) => ({ identity, lastSeen: new Date(seen).toISOString() }));
}
export function knownIdentitySet(existing, now = new Date()) {
  const nowMs = now instanceof Date ? now.getTime() : Number(now);
  const cutoff = nowMs - KNOWN_IDENTITY_DAYS * 86400000;
  const out = new Set();
  for (const e of Array.isArray(existing) ? existing : []) {
    const valid = validKnownEntry(e, nowMs, cutoff);
    if (valid) out.add(valid[0]);
  }
  return out;
}

// Group by identity so duplicate records for one device in a single
// scan do not silently collapse to whichever came last.
function groupByIdentity(list) {
  const groups = new Map();
  for (const d of list || []) {
    const identity = deviceIdentity(d);
    if (!groups.has(identity)) groups.set(identity, []);
    groups.get(identity).push(d);
  }
  return groups;
}

// Diff previous vs next inventory. First scan (baseline=true) records
// no events: everything is "known" by definition, so no false alerts.
// knownIdentities (persisted per-home history) + scope (in-process
// debounce registry) suppress re-alerting a returning known device.
export function diffDevices(previous, next, { now = new Date(), baseline = false,
    knownIdentities = null, scope = "" } = {}) {
  const nowMs = now instanceof Date ? now.getTime() : Number(now);
  const callSeq = ++diffSeq;
  const prev = groupByIdentity(previous);
  const curr = groupByIdentity(next);
  // Snapshot who was known BEFORE this scan, then record everything
  // observed so a later disappearance/return pair is recognized even
  // when the caller passes no persisted history.
  const returning = registryReturning(scope, nowMs, callSeq);
  for (const identity of knownIdentitySet(knownIdentities, nowMs)) returning.add(identity);
  registryRecord(scope, [...prev.keys(), ...curr.keys()], nowMs, callSeq);
  if (baseline) return [];
  const at = new Date(nowMs).toISOString();
  const events = [];
  for (const [identity, group] of curr) {
    const d = group[0];
    const beforeGroup = prev.get(identity);
    if (!beforeGroup) {
      if (returning.has(identity)) continue; // returning known device: no re-alert
      events.push({ id: eventId(), type: "new-device", at, identity,
        name: displayName(d), mac: String(d.mac || ""), ip: String(d.ip || d.address || ""),
        acknowledged: false });
      continue;
    }
    const before = beforeGroup[0];
    // Firmware appearing, disappearing, or changing are all observed
    // changes. With duplicate records, any reported value that differs
    // from the previous scan's values is the observed change.
    const prevFw = new Set(beforeGroup.map(firmwareOf));
    const currFw = [...new Set(group.map(firmwareOf))];
    const changedTo = currFw.find((fw) => !prevFw.has(fw));
    const goneFw = [...prevFw].find((fw) => !currFw.includes(fw));
    // Sets differ in either direction = observed change, including a
    // duplicate record's firmware value disappearing (QA pass 6:
    // prev {1.0,2.0} -> curr {1.0} previously emitted nothing).
    if (changedTo !== undefined || goneFw !== undefined) {
      const from = goneFw !== undefined ? goneFw : firmwareOf(before);
      const to = changedTo !== undefined ? changedTo : currFw[0];
      events.push({ id: eventId(), type: "firmware-changed", at, identity,
        name: displayName(d), mac: String(d.mac || ""), ip: String(d.ip || d.address || ""),
        from: from || "not reported", to: to || "not reported", acknowledged: true });
    }
  }
  for (const [identity, group] of prev) {
    if (!curr.has(identity)) {
      const d = group[0];
      events.push({ id: eventId(), type: "disappeared", at, identity,
        name: displayName(d), mac: String(d.mac || ""), ip: String(d.ip || d.address || ""),
        acknowledged: true });
    }
  }
  return events;
}

export function appendEvents(existing, fresh) {
  return [...(Array.isArray(existing) ? existing : []), ...(fresh || [])].slice(-EVENT_CAP);
}

const withinDays = (iso, now, days) => {
  const t = Date.parse(iso || "");
  return Number.isFinite(t) && now - t <= days * 86400000 && t <= now + 86400000;
};

// Honest 30-day proof: counts of observed facts only.
export function proofReport(rec, analyzedDevices, now = Date.now()) {
  const history = (Array.isArray(rec?.scanHistory) ? rec.scanHistory : [])
    .filter((s) => withinDays(s?.at, now, 30));
  const events = (Array.isArray(rec?.changeEvents) ? rec.changeEvents : [])
    .filter((e) => withinDays(e?.at, now, 30));
  const guidance = (Array.isArray(rec?.updateRequests) ? rec.updateRequests : [])
    .filter((r) => withinDays(r?.requested, now, 30));
  const fwChecks = (Array.isArray(rec?.firmwareChecks) ? rec.firmwareChecks : [])
    .filter((c) => withinDays(c?.checkedAt, now, 30));
  const devices = analyzedDevices || [];
  const needingAttention = devices.filter((d) => d.status === "orange" || d.status === "red").length;
  const firstRisk = history.length ? Number(history[0].needingAttention) : null;
  return {
    windowDays: 30,
    scans: history.length,
    devicesNow: devices.length,
    newDevices: events.filter((e) => e.type === "new-device").length,
    firmwareChangesObserved: events.filter((e) => e.type === "firmware-changed").length,
    disappeared: events.filter((e) => e.type === "disappeared").length,
    guidanceRequested: guidance.length,
    // Owner confirmations counted separately — never updates applied.
    ownerConfirmations: (Array.isArray(rec?.confirmationLog) ? rec.confirmationLog : [])
      .filter((c) => withinDays(c?.at, now, 30)).length,
    firmwareChecks: fwChecks.length,
    deepThreatChecks: (Array.isArray(rec?.sentinelReports) ? rec.sentinelReports : [])
      .filter((r) => r?.schemaVersion >= 3 && withinDays(r.receivedAt || r.scannedAtUtc, now, 30)).length,
    // Owner-approved firewall fixes the scanner reported applied.
    firewallFixesApplied: (Array.isArray(rec?.firewallFixLog) ? rec.firewallFixLog : [])
      .filter((f) => f?.result === "applied" && withinDays(f.at, now, 30)).length,
    defenderScansRun: (Array.isArray(rec?.defenderScanLog) ? rec.defenderScanLog : [])
      .filter((s) => withinDays(s?.at, now, 30)).length,
    // Paid Knight PC proof lines: backup last-verified age from the
    // latest report carrying one, tune-up fixes applied. "Last
    // verified" only — never a claim files are backed up.
    backupLastVerifiedAgeDays: (() => {
      const reports = (Array.isArray(rec?.sentinelReports) ? rec.sentinelReports : [])
        .filter((r) => r?.schemaVersion >= 5 &&
          Number.isFinite(r.metrics?.backupLastVerifiedAgeDays));
      return reports.length
        ? reports.at(-1).metrics.backupLastVerifiedAgeDays : null;
    })(),
    tuneupFixesApplied: (Array.isArray(rec?.tuneupFixLog) ? rec.tuneupFixLog : [])
      .filter((f) => f?.result === "applied" && withinDays(f.at, now, 30)).length,
    needingAttentionNow: needingAttention,
    needingAttentionAtWindowStart: Number.isFinite(firstRisk) ? firstRisk : null,
    // Net change only — never "risks closed by us" without evidence.
    attentionNetChange: Number.isFinite(firstRisk) ? needingAttention - firstRisk : null,
  };
}
