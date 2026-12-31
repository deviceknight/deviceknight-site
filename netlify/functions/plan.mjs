// DeviceKnight plan gating (Dec 30 direction).
// Free = scan only. Paid (Knight) = status, fixes, PC scanning, alerts,
// proof, roadmap features. Pilot (Founding 50) = paid features free
// until launch. No billing/pricing yet — plan is an account field only.
//
// Launch flip: set env DEFAULT_PLAN=free and new registrations become
// free (Founding cap no longer applies); existing pilot/paid accounts
// keep their stored plan. DEFAULT_PLAN unset/invalid = pilot, so the
// current pilot behavior is unchanged until the operator flips it.
// Legacy records with no plan field are pilot (they registered during
// the pilot); a present-but-corrupt plan value fails closed to free.
// Gating is enforced server-side in api.mjs: locked detail
// is stripped from API responses, never merely hidden in the UI.
export const PLANS = ["free", "paid", "pilot"];
export const UPGRADE_COPY =
  "Knight plan — coming at launch. Founding 50 included free during pilot.";

export function defaultPlan(env = {}) {
  const v = String(env.DEFAULT_PLAN || "").trim().toLowerCase();
  return PLANS.includes(v) ? v : "pilot";
}
export function planOf(rec) {
  // Legacy records with no plan field (registered during the pilot,
  // before plans existed) are pilot — intentional, keep. But a plan
  // field that is present and corrupt/unrecognized fails CLOSED to
  // free: damaged data must never grant paid features.
  const raw = rec?.plan;
  if (raw === undefined || raw === null) return "pilot";
  if (typeof raw !== "string") return "free";
  const v = raw.trim().toLowerCase();
  // A present-but-empty/whitespace plan is corrupt, not legacy: legacy
  // records have no field at all (handled above). Fail closed (QA
  // Dec 31 pass 4: "" and "   " previously granted pilot).
  return PLANS.includes(v) ? v : "free";
}
export const hasPaidFeatures = (rec) => planOf(rec) !== "free";

// Fields a free account may see per device: identity/list only.
// Everything else (status, findings, firmware, serial, ports,
// confirmations, OS) is paid detail and must not leave the server.
const FREE_DEVICE_FIELDS = [
  "name", "friendly_name", "hostname", "device_type", "type",
  "manufacturer", "vendor", "model", "ip", "address", "mac",
  "first_seen", "last_seen",
  // Owner's own labels + grouping: renaming/retyping/searching your
  // own list is free. detected_type is what the scan reported.
  "owner_name", "owner_type", "detected_type", "device_category",
  "owner_edited", "owner_edited_at", "owner_override_stale",
];
export function stripDeviceForFree(device) {
  const out = { locked: true };
  for (const k of FREE_DEVICE_FIELDS) {
    const v = device?.[k];
    // Scalar only: an allowlisted field holding a nested object/array
    // (corrupt stored record) must not smuggle paid detail past the
    // allowlist (QA Dec 31 pass 4).
    if ((typeof v === "string" && v !== "") ||
        (typeof v === "number" && Number.isFinite(v)) ||
        typeof v === "boolean") out[k] = v;
  }
  return out;
}

// Tease counts are the only paid-derived numbers a free account gets:
// how many need attention, never which ones or why.
export function attentionCounts(devices, sentinelLatest, changeEvents, extra = {}) {
  const needingAttention = (devices || [])
    .filter((d) => d.status === "orange" || d.status === "red").length;
  const checks = sentinelLatest?.checks || {};
  const pcWorthALook = sentinelLatest
    ? Object.values(checks).filter((s) => s === "review").length
    : null;
  const changes = Array.isArray(changeEvents) ? changeEvents.length : 0;
  const deep = sentinelLatest?.deep;
  const deepFlagged = deep ? (deep.suspiciousProcesses?.length || 0) +
    (deep.persistence?.flagged?.length || 0) + (deep.hosts?.flagged || 0) : null;
  const out = { needingAttention, pcWorthALook, changes };
  if (deepFlagged != null) out.deepFlagged = deepFlagged;
  // Firewall tease: one count only (flagged rules + profiles off +
  // logging off + a public/mixed network type), never which ones.
  // null when the latest report carries no firewall data.
  const fw = deep?.firewall;
  out.firewallFlagged = fw
    ? (fw.rules?.flagged?.length || 0)
      + ["domain", "private", "public"].filter((n) => fw.profiles?.[n]?.enabled === false).length
      + ["domain", "private", "public"].filter((n) => fw.profiles?.[n]?.logging === false).length
      + (fw.networkProfile === "public" || fw.networkProfile === "mixed" ? 1 : 0)
    : null;
  // Paid Knight PC features (Dec 31): counts only for free —
  // scam-guard alerts, backup/tune-up findings, census verdicts
  // needing attention. Never names, providers, or reasons.
  out.scamAlerts = Number.isInteger(extra.scamAlerts) ? extra.scamAlerts : 0;
  out.censusFlagged = Number.isInteger(extra.censusFlagged) ? extra.censusFlagged : 0;
  const backup = deep?.backup;
  out.backupFlagged = backup
    ? ((backup.providers || []).some((p) => p.present && p.running === true) &&
       !backup.diskFullRisk ? 0 : 1)
    : null;
  const tuneup = deep?.tuneup;
  out.tuneupFlagged = tuneup
    ? (tuneup.startupHeavy?.length || 0)
      + (tuneup.duplicateAntivirus ? 1 : 0)
      + (Number.isFinite(tuneup.diskFreePercent) && tuneup.diskFreePercent < 15 ? 1 : 0)
    : null;
  return out;
}
