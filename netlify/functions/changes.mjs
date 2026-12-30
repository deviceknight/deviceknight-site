// Resident-agent change detection + monthly proof (phase 1).
// Pure functions: diff two inventories, aggregate honest 30-day proof.
// No update-applied claims are ever derived here — only observed facts.
import { randomBytes } from "node:crypto";

export const EVENT_CAP = 100;
export const SCAN_HISTORY_CAP = 60;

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

// Diff previous vs next inventory. First scan (baseline=true) records
// no events: everything is "known" by definition, so no false alerts.
export function diffDevices(previous, next, { now = new Date(), baseline = false } = {}) {
  if (baseline) return [];
  const at = now.toISOString();
  const prev = new Map((previous || []).map((d) => [deviceIdentity(d), d]));
  const curr = new Map((next || []).map((d) => [deviceIdentity(d), d]));
  const events = [];
  for (const [identity, d] of curr) {
    const before = prev.get(identity);
    if (!before) {
      events.push({ id: eventId(), type: "new-device", at, identity,
        name: displayName(d), mac: String(d.mac || ""), ip: String(d.ip || d.address || ""),
        acknowledged: false });
      continue;
    }
    const from = firmwareOf(before), to = firmwareOf(d);
    if (from && to && from !== to) {
      events.push({ id: eventId(), type: "firmware-changed", at, identity,
        name: displayName(d), mac: String(d.mac || ""), ip: String(d.ip || d.address || ""),
        from, to, acknowledged: true });
    }
  }
  for (const [identity, d] of prev) {
    if (!curr.has(identity)) {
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
    .filter((s) => withinDays(s.at, now, 30));
  const events = (Array.isArray(rec?.changeEvents) ? rec.changeEvents : [])
    .filter((e) => withinDays(e.at, now, 30));
  const guidance = (Array.isArray(rec?.updateRequests) ? rec.updateRequests : [])
    .filter((r) => withinDays(r.requested, now, 30));
  const fwChecks = (Array.isArray(rec?.firmwareChecks) ? rec.firmwareChecks : [])
    .filter((c) => withinDays(c.checkedAt, now, 30));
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
      .filter((c) => withinDays(c.at, now, 30)).length,
    firmwareChecks: fwChecks.length,
    needingAttentionNow: needingAttention,
    needingAttentionAtWindowStart: Number.isFinite(firstRisk) ? firstRisk : null,
    // Net change only — never "risks closed by us" without evidence.
    attentionNetChange: Number.isFinite(firstRisk) ? needingAttention - firstRisk : null,
  };
}
