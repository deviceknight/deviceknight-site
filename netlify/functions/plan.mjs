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
// the pilot). Gating is enforced server-side in api.mjs: locked detail
// is stripped from API responses, never merely hidden in the UI.
export const PLANS = ["free", "paid", "pilot"];
export const UPGRADE_COPY =
  "Knight plan — coming at launch. Founding 50 included free during pilot.";

export function defaultPlan(env = {}) {
  const v = String(env.DEFAULT_PLAN || "").trim().toLowerCase();
  return PLANS.includes(v) ? v : "pilot";
}
export function planOf(rec) {
  const v = String(rec?.plan || "").trim().toLowerCase();
  return PLANS.includes(v) ? v : "pilot";
}
export const hasPaidFeatures = (rec) => planOf(rec) !== "free";

// Fields a free account may see per device: identity/list only.
// Everything else (status, findings, firmware, serial, ports,
// confirmations, OS) is paid detail and must not leave the server.
const FREE_DEVICE_FIELDS = [
  "name", "friendly_name", "hostname", "device_type", "type",
  "manufacturer", "vendor", "model", "ip", "address", "mac",
  "first_seen", "last_seen",
];
export function stripDeviceForFree(device) {
  const out = { locked: true };
  for (const k of FREE_DEVICE_FIELDS) {
    if (device?.[k] !== undefined && device[k] !== "") out[k] = device[k];
  }
  return out;
}

// Tease counts are the only paid-derived numbers a free account gets:
// how many need attention, never which ones or why.
export function attentionCounts(devices, sentinelLatest, changeEvents) {
  const needingAttention = (devices || [])
    .filter((d) => d.status === "orange" || d.status === "red").length;
  const checks = sentinelLatest?.checks || {};
  const pcWorthALook = sentinelLatest
    ? Object.values(checks).filter((s) => s === "review").length
    : null;
  const changes = Array.isArray(changeEvents) ? changeEvents.length : 0;
  return { needingAttention, pcWorthALook, changes };
}
