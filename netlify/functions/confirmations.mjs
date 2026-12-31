// Owner manual confirmations (Dec 30): "If a person checks the
// router or windows manually, they should be able to confirm it's up
// to date." Honest labeling throughout: owner-confirmed is never
// DeviceKnight-verified and never counts as an update we applied.
// Device confirmations expire after 90 days, or immediately when the
// scanned firmware changes or disappears, a new risk finding appears,
// or a known finding escalates (orange -> red). Red risk
// findings (e.g. Telnet) are never cleared by a confirmation.
import { deviceIdentity } from "./changes.mjs";

export const DEVICE_CONFIRM_DAYS = 90;
export const PC_CONFIRM_DAYS = 30;
export const CONFIRM_CAP = 100;
const DAY = 86400000;
const fwOf = (d) => String(d?.firmware || d?.firmwareVersion || "").trim();
const riskFindings = (d) => (d?.findings || [])
  .filter((f) => f && (f.severity === "orange" || f.severity === "red") && f.code);
const findingCodes = (d) => riskFindings(d).map((f) => f.code);
const SEVERITY_RANK = { orange: 1, red: 2 };

export function makeConfirmation(device, { firmware = "", now = new Date() } = {}) {
  const findings = riskFindings(device).slice(0, 20);
  return {
    at: now.toISOString(),
    source: "owner",
    firmware: String(firmware || "").trim().slice(0, 80) || undefined,
    scannedFirmware: fwOf(device) || undefined,
    findingCodes: findings.map((f) => String(f.code).slice(0, 80)),
    // Severity at confirm time, so the same finding escalating
    // orange -> red later invalidates (a code list alone cannot tell
    // escalation from a finding the owner already saw at red).
    findingSeverities: Object.fromEntries(
      findings.map((f) => [String(f.code).slice(0, 80), f.severity])),
    // Maker/model at confirm time: a different device that later
    // takes the same IP+name (no-MAC identity) must not inherit the
    // confirmation. Compared only when both sides report a value.
    ...(device?.manufacturer ? { manufacturer: String(device.manufacturer).slice(0, 80) } : {}),
    ...(device?.model ? { model: String(device.model).slice(0, 120) } : {}),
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
  // Firmware evidence that was present at confirm time and has since
  // disappeared from the scan: the basis for the confirmation is gone,
  // so it no longer applies. (Owner-entered firmware with no scanned
  // value at confirm time is different — absence there is the status
  // quo, not a change.)
  if (!scanned && conf.scannedFirmware) {
    return { active: false, reason: "firmware-changed" };
  }
  // Symmetric case: no firmware evidence at confirm time (none scanned,
  // none owner-entered) and the scan now reports one — that version was
  // never part of what the owner confirmed, and it may be outdated.
  if (scanned && !baseline) {
    return { active: false, reason: "firmware-changed" };
  }
  const normFact = (v) => String(v || "").trim().toLowerCase();
  for (const key of ["manufacturer", "model"]) {
    if (conf[key] && device?.[key] && normFact(conf[key]) !== normFact(device[key])) {
      return { active: false, reason: "device-changed" };
    }
  }
  // Corrupt stored findingCodes (non-array) must fail closed, not throw
  // and take the dashboard down with it (QA pass 6).
  if (conf.findingCodes !== undefined && !Array.isArray(conf.findingCodes)) {
    return { active: false, reason: "invalid" };
  }
  const known = new Set((conf.findingCodes || []).filter((c) => typeof c === "string"));
  const severities = conf.findingSeverities && typeof conf.findingSeverities === "object"
    ? conf.findingSeverities : null;
  const fresh = [];
  for (const f of riskFindings(device)) {
    if (!known.has(f.code)) { fresh.push(f.code); continue; }
    // Same finding, worse severity than when the owner confirmed:
    // they never agreed to this level of risk. Legacy confirmations
    // recorded no severity, so a known finding now at red cannot be
    // proven to have been red when confirmed — fail closed.
    const was = severities?.[f.code];
    if (was === undefined
      ? f.severity === "red"
      : (SEVERITY_RANK[f.severity] || 0) > (SEVERITY_RANK[was] || 0)) {
      fresh.push(f.code);
    }
  }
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
