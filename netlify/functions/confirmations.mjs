// Owner manual confirmations (Dec 30): "If a person checks the
// router or windows manually, they should be able to confirm it's up
// to date." Honest labeling throughout: owner-confirmed is never
// DeviceKnight-verified and never counts as an update we applied.
// Device confirmations expire after 90 days, or immediately when the
// scanned firmware changes or a new risk finding appears. Red risk
// findings (e.g. Telnet) are never cleared by a confirmation.
import { deviceIdentity } from "./changes.mjs";

export const DEVICE_CONFIRM_DAYS = 90;
export const PC_CONFIRM_DAYS = 30;
export const CONFIRM_CAP = 100;
const DAY = 86400000;
const fwOf = (d) => String(d?.firmware || d?.firmwareVersion || "").trim();
const findingCodes = (d) => (d?.findings || [])
  .filter((f) => f.severity === "orange" || f.severity === "red")
  .map((f) => f.code);

export function makeConfirmation(device, { firmware = "", now = new Date() } = {}) {
  return {
    at: now.toISOString(),
    source: "owner",
    firmware: String(firmware || "").trim().slice(0, 80) || undefined,
    scannedFirmware: fwOf(device) || undefined,
    findingCodes: findingCodes(device).slice(0, 20),
  };
}

// Why a confirmation no longer applies, or null when active.
export function confirmationState(conf, device, now = Date.now()) {
  if (!conf || conf.source !== "owner") return { active: false, reason: "none" };
  const at = Date.parse(conf.at || "");
  if (!Number.isFinite(at) || at > now + DAY) return { active: false, reason: "invalid" };
  if (now - at > DEVICE_CONFIRM_DAYS * DAY) return { active: false, reason: "expired" };
  const scanned = fwOf(device);
  const baseline = conf.scannedFirmware || conf.firmware || "";
  if (scanned && baseline && scanned !== baseline) {
    return { active: false, reason: "firmware-changed" };
  }
  const known = new Set(conf.findingCodes || []);
  const fresh = findingCodes(device).filter((c) => !known.has(c));
  if (fresh.length) return { active: false, reason: "new-finding", codes: fresh };
  return { active: true, reason: "active" };
}

// Apply stored confirmations to analyzed devices. Active confirmation:
// Review (orange) clears to Good with an owner badge; red risk stays
// red. Expired/invalidated: status stands, note explains why.
export function applyConfirmations(devices, confirmations, now = Date.now()) {
  const map = confirmations && typeof confirmations === "object" ? confirmations : {};
  return (devices || []).map((d) => {
    const conf = map[deviceIdentity(d)];
    if (!conf) return d;
    const state = confirmationState(conf, d, now);
    if (!state.active) {
      if (state.reason === "none" || state.reason === "invalid") return d;
      return { ...d, manualConfirmationExpired: { at: conf.at, reason: state.reason } };
    }
    const hasRed = (d.findings || []).some((f) => f.severity === "red");
    return {
      ...d,
      status: hasRed ? "red" : "green",
      manualConfirmation: { at: conf.at, firmware: conf.firmware || null, source: "owner" },
    };
  });
}

export function pruneConfirmations(map) {
  const entries = Object.entries(map && typeof map === "object" ? map : {})
    .filter(([, v]) => v && v.source === "owner" && Number.isFinite(Date.parse(v.at || "")))
    .sort((a, b) => Date.parse(a[1].at) - Date.parse(b[1].at));
  return Object.fromEntries(entries.slice(-CONFIRM_CAP));
}

// PC check Windows Update snooze: owner-confirmed hides that one
// finding for 30 days, unless a later PC check shows newer evidence
// (update age jumped beyond what elapsed time explains).
export function pcConfirmationState(conf, report, now = Date.now()) {
  if (!conf || conf.source !== "owner") return { active: false, reason: "none" };
  const at = Date.parse(conf.at || "");
  if (!Number.isFinite(at) || at > now + DAY) return { active: false, reason: "invalid" };
  if (now - at > PC_CONFIRM_DAYS * DAY) return { active: false, reason: "expired" };
  const age = report?.metrics?.windowsUpdateAgeDays;
  const baseAge = conf.windowsUpdateAgeDays;
  if (Number.isFinite(age) && Number.isFinite(baseAge)) {
    const expected = baseAge + Math.floor((now - at) / DAY) + 2;
    if (age > expected) return { active: false, reason: "newer-evidence" };
  }
  return { active: true, reason: "active" };
}
