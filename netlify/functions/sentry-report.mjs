// DeviceKnight PC check — validator for Sentinel/Sentry summaries.
// schemaVersion 1 = legacy manual Sentinel summary (14 codes, kept so
// stored reports and the session paste endpoint keep working).
// schemaVersion 2 = automatic this-PC check run by the DeviceKnight
// scanner shortcut (expanded codes + bounded numeric metrics only).
//
// Strict by design: exact field set, exact check codes per version, exact status
// vocabulary, and the three capabilities Sentinel v1 does not have
// (keylogger / tracking / malware) must stay "not_assessed" — a report
// claiming otherwise is rejected, never stored. Coverage is recomputed
// server-side: "partial" if any check is not_assessed, else "limited";
// a supplied coverage that disagrees with the recomputed value is
// rejected. Because the three not-assessed codes are constant in v1,
// every valid v1 report is partial coverage. No status here is a clean
// verdict: observed = a bounded setting was seen, review = look at it,
// not_assessed = not checked.
import { createHash } from "node:crypto";
import { BadInput } from "./validate.mjs";

export const SENTINEL_CHECK_CODES = [
  "DK-DEF-AV", "DK-DEF-RT", "DK-DEF-TAMPER", "DK-DEF-SIG", "DK-DEF-HISTORY",
  "DK-FW-DOMAIN", "DK-FW-PRIVATE", "DK-FW-PUBLIC",
  "DK-STARTUP", "DK-EXT-CHROME", "DK-EXT-EDGE",
  "DK-KEYLOGGER", "DK-TRACKING", "DK-MALWARE",
];
// v2 additions: automatic PC check (Dec 30). Counts/ages live in the
// strict metrics object below — never names, paths, or file lists.
export const SENTINEL_V2_EXTRA_CODES = [
  "DK-DEF-QUICKSCAN", "DK-WIN-UPDATE", "DK-WIN-REBOOT", "DK-UAC",
  "DK-ADMIN-ACCOUNT", "DK-RDP", "DK-SMB1", "DK-REMOTE-TOOLS",
  "DK-BITLOCKER", "DK-SECUREBOOT",
];
export const SENTINEL_V2_CHECK_CODES = [
  ...SENTINEL_CHECK_CODES.slice(0, 11),
  ...SENTINEL_V2_EXTRA_CODES,
  ...SENTINEL_CHECK_CODES.slice(11),
];
export const SENTINEL_METRIC_KEYS = [
  "defenderSignatureAgeDays", "defenderQuickScanAgeDays", "defenderDetectionCount",
  "windowsUpdateAgeDays", "startupCount", "remoteAccessToolCount",
  "chromeExtensionCount", "chromeRiskyExtensionCount",
  "edgeExtensionCount", "edgeRiskyExtensionCount",
];
const METRIC_MAX = {
  defenderSignatureAgeDays: 3650, defenderQuickScanAgeDays: 3650,
  defenderDetectionCount: 10000, windowsUpdateAgeDays: 3650,
  startupCount: 1000, remoteAccessToolCount: 100,
  chromeExtensionCount: 1000, chromeRiskyExtensionCount: 1000,
  edgeExtensionCount: 1000, edgeRiskyExtensionCount: 1000,
};
export const SENTINEL_STATUSES = ["observed", "review", "not_assessed"];
// Capabilities Sentinel v1 deliberately does not assess (schema const).
export const SENTINEL_NOT_ASSESSED_ONLY = ["DK-KEYLOGGER", "DK-TRACKING", "DK-MALWARE"];

export const SENTINEL_CHECK_LABELS = {
  "DK-DEF-AV": "Windows Defender antivirus",
  "DK-DEF-RT": "Defender real-time protection",
  "DK-DEF-TAMPER": "Defender tamper protection",
  "DK-DEF-SIG": "Defender signature freshness",
  "DK-DEF-HISTORY": "Defender detection history",
  "DK-FW-DOMAIN": "Windows Firewall (domain network)",
  "DK-FW-PRIVATE": "Windows Firewall (private network)",
  "DK-FW-PUBLIC": "Windows Firewall (public network)",
  "DK-STARTUP": "Startup programs (Run keys)",
  "DK-EXT-CHROME": "Chrome extension permissions",
  "DK-EXT-EDGE": "Edge extension permissions",
  "DK-DEF-QUICKSCAN": "Defender quick scan recency",
  "DK-WIN-UPDATE": "Windows Update recency",
  "DK-WIN-REBOOT": "Windows restart pending",
  "DK-UAC": "User Account Control prompts",
  "DK-ADMIN-ACCOUNT": "Daily account is an administrator",
  "DK-RDP": "Remote Desktop",
  "DK-SMB1": "Old SMBv1 file sharing",
  "DK-REMOTE-TOOLS": "Remote-access tools present",
  "DK-BITLOCKER": "BitLocker drive encryption",
  "DK-SECUREBOOT": "Secure Boot",
  "DK-KEYLOGGER": "Keylogger / spyware detection",
  "DK-TRACKING": "Tracker detection",
  "DK-MALWARE": "Malware file scan",
};

const REPORT_FIELDS_V1 = ["schemaVersion", "scanId", "agentVersion", "scannedAtUtc", "coverage", "checks"];
const REPORT_FIELDS_V2 = [...REPORT_FIELDS_V1, "metrics"];
// v2 optional local-PC identity (QA pass 2): owner device only, bounded.
export const PC_IDENTITY_KEYS = ["manufacturer","model","serial","mac","ip","operatingSystem"];
const SCAN_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const AGENT_VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9]+)?$/;
const UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?Z$/;

// Plausible scan-time window (API contract): at most 7 days in the past,
// at most 5 minutes in the future (clock skew). Receipt time, set by the
// caller, is what orders history.
export const SENTINEL_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
export const SENTINEL_MAX_FUTURE_MS = 5 * 60 * 1000;
// Raw ingest cap. The canonical summary is ~1 KB; the Sentinel CLI
// local report also carries evidence/advice strings (stripped by the
// adapter, never stored), so the raw cap allows those while still
// bounding abuse. Stored summaries remain summary-only.
export const SENTINEL_REPORT_MAX_BYTES = 64 * 1024;

const isPlainObject = (v) => Boolean(v) && typeof v === "object" && !Array.isArray(v);
const bad = (msg) => { throw new BadInput(msg); };

export function recomputeCoverage(checks, codes = SENTINEL_CHECK_CODES) {
  return codes.some((c) => checks[c] === "not_assessed") ? "partial" : "limited";
}

function validateMetrics(input) {
  if (!isPlainObject(input)) bad("invalid sentinel metrics");
  const keys = Object.keys(input);
  if (keys.length !== SENTINEL_METRIC_KEYS.length ||
      !SENTINEL_METRIC_KEYS.every((k) => k in input)) bad("invalid sentinel metrics");
  const metrics = {};
  for (const key of SENTINEL_METRIC_KEYS) {
    const v = input[key];
    if (v !== null && (!Number.isInteger(v) || v < 0 || v > METRIC_MAX[key])) {
      bad("invalid sentinel metric value");
    }
    metrics[key] = v;
  }
  return metrics;
}

export function validatePcIdentity(input) {
  if (input === undefined || input === null) return null;
  if (!isPlainObject(input)) bad("invalid pc identity");
  const keys = Object.keys(input);
  if (keys.some((k) => !PC_IDENTITY_KEYS.includes(k))) bad("invalid pc identity");
  const out = {};
  for (const k of PC_IDENTITY_KEYS) {
    const v = input[k];
    if (v === undefined || v === null || v === "") { out[k] = null; continue; }
    if (typeof v !== "string" || v.length > 80 || /[\u0000-\u001f\u007f]/.test(v)) bad("invalid pc identity value");
    out[k] = v.trim() || null;
  }
  if (out.mac && !/^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(out.mac)) bad("invalid pc mac");
  if (out.ip && !/^(\d{1,3}\.){3}\d{1,3}$/.test(out.ip)) bad("invalid pc ip");
  // Placeholder serials from OEMs are not identity.
  if (out.serial && /^(to be filled.*|default string|none|n\/a|0+)$/i.test(out.serial)) out.serial = null;
  return out;
}

// Validate + sanitize a Sentinel summary. Returns a fresh summary-only
// object in canonical field/code order; throws BadInput (400) on any
// schema violation. `enforceWindow:false` is for re-reading stored
// reports, whose scan time legitimately ages past the ingest window.
export function validateSentinelReport(input, { now = Date.now(), enforceWindow = true } = {}) {
  if (!isPlainObject(input)) bad("invalid sentinel report");
  if (input.schemaVersion !== 1 && input.schemaVersion !== 2) bad("unsupported sentinel schema version");
  const fields = input.schemaVersion === 2 ? REPORT_FIELDS_V2 : REPORT_FIELDS_V1;
  const codes = input.schemaVersion === 2 ? SENTINEL_V2_CHECK_CODES : SENTINEL_CHECK_CODES;
  const keys = Object.keys(input);
  const allowed = input.schemaVersion === 2 ? [...fields, "identity"] : fields;
  if (!fields.every((f) => f in input) || keys.some((k) => !allowed.includes(k))) {
    bad("invalid sentinel report fields");
  }
  if (typeof input.scanId !== "string" || !SCAN_ID_RE.test(input.scanId)) bad("invalid sentinel scan id");
  if (typeof input.agentVersion !== "string" || input.agentVersion.length > 32 ||
      !AGENT_VERSION_RE.test(input.agentVersion)) bad("invalid sentinel agent version");
  if (typeof input.scannedAtUtc !== "string" || input.scannedAtUtc.length > 35 ||
      !UTC_RE.test(input.scannedAtUtc)) bad("invalid sentinel scan time");
  const scannedMs = Date.parse(input.scannedAtUtc);
  if (!Number.isFinite(scannedMs)) bad("invalid sentinel scan time");
  if (enforceWindow && (scannedMs < now - SENTINEL_MAX_AGE_MS || scannedMs > now + SENTINEL_MAX_FUTURE_MS)) {
    bad("sentinel scan time out of range");
  }
  if (input.coverage !== "limited" && input.coverage !== "partial") bad("invalid sentinel coverage");

  if (!isPlainObject(input.checks)) bad("invalid sentinel checks");
  const checkKeys = Object.keys(input.checks);
  if (checkKeys.length !== codes.length ||
      !codes.every((c) => c in input.checks)) {
    bad("invalid sentinel checks");
  }
  const checks = {};
  for (const code of codes) {
    const status = input.checks[code];
    if (!SENTINEL_STATUSES.includes(status)) bad("invalid sentinel check status");
    if (SENTINEL_NOT_ASSESSED_ONLY.includes(code) && status !== "not_assessed") {
      bad("sentinel check must be not_assessed in v1");
    }
    checks[code] = status;
  }

  const coverage = recomputeCoverage(checks, codes);
  if (input.coverage !== coverage) bad("sentinel coverage does not match checks");

  const out = {
    schemaVersion: input.schemaVersion,
    scanId: input.scanId,
    agentVersion: input.agentVersion,
    scannedAtUtc: new Date(scannedMs).toISOString(),
    coverage,
    checks,
  };
  if (input.schemaVersion === 2) {
    out.metrics = validateMetrics(input.metrics);
    const identity = validatePcIdentity(input.identity);
    if (identity) out.identity = identity;
  }
  return out;
}

// --- Sentinel CLI local-report adapter (Round 3) ---
// The Windows CLI (Sentinel-1.0 src/Sentinel/Program.cs) prints a
// LOCAL report, not the cloud summary:
//   { "version": "1.0.0-dev",
//     "scannedAtUtc": "2026-12-25T12:00:00.1234567+00:00",
//     "coverage": "partial",
//     "findings": [ { "code", "status", "evidence", "advice" } x14 ] }
// (System.Text.Json web defaults: camelCase; DateTimeOffset.UtcNow
// serializes with a +00:00 offset and up to 7 fractional digits.)
// There is no scanId/schemaVersion. This adapter converts it to the
// canonical summary, PRIVACY-FIRST: evidence/advice strings are
// validated only for type/bounds and then dropped — never copied,
// stored, or returned. The scanId is derived deterministically from
// the summary content (SHA-256, shaped as a UUIDv4) so re-pasting
// the same CLI report is idempotent (duplicate), while any changed
// status/time/version yields a different id.
const CLI_FIELDS = ["version", "scannedAtUtc", "coverage", "findings"];
const CLI_FINDING_FIELDS = ["code", "status", "evidence", "advice"];
const CLI_TIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?(Z|[+-]\d{2}:\d{2})$/;

export function isSentinelCliReport(input) {
  return isPlainObject(input) && Array.isArray(input.findings);
}

export function adaptSentinelCliReport(input, opts = {}) {
  if (!isPlainObject(input)) bad("invalid sentinel report");
  const keys = Object.keys(input);
  if (keys.length !== CLI_FIELDS.length || !CLI_FIELDS.every((f) => f in input)) {
    bad("invalid sentinel report fields");
  }
  if (typeof input.version !== "string") bad("invalid sentinel agent version");
  if (typeof input.scannedAtUtc !== "string" || input.scannedAtUtc.length > 40 ||
      !CLI_TIME_RE.test(input.scannedAtUtc)) bad("invalid sentinel scan time");
  const scannedMs = Date.parse(input.scannedAtUtc);
  if (!Number.isFinite(scannedMs)) bad("invalid sentinel scan time");
  if (input.coverage !== "limited" && input.coverage !== "partial") bad("invalid sentinel coverage");
  if (!Array.isArray(input.findings) || input.findings.length !== SENTINEL_CHECK_CODES.length) {
    bad("invalid sentinel findings");
  }
  const checks = {};
  for (const finding of input.findings) {
    if (!isPlainObject(finding)) bad("invalid sentinel finding");
    const fkeys = Object.keys(finding);
    if (fkeys.length !== CLI_FINDING_FIELDS.length ||
        !CLI_FINDING_FIELDS.every((f) => f in finding)) bad("invalid sentinel finding fields");
    const { code, status, evidence, advice } = finding;
    if (!SENTINEL_CHECK_CODES.includes(code)) bad("invalid sentinel check code");
    if (code in checks) bad("duplicate sentinel check code");
    if (!SENTINEL_STATUSES.includes(status)) bad("invalid sentinel check status");
    // Evidence/advice: type/bounds only, then stripped (privacy).
    if (typeof evidence !== "string" || evidence.length > 2000 ||
        typeof advice !== "string" || advice.length > 2000) bad("invalid sentinel finding text");
    checks[code] = status;
  }
  // Canonical code order regardless of CLI finding order.
  const orderedChecks = {};
  for (const code of SENTINEL_CHECK_CODES) orderedChecks[code] = checks[code];
  const scannedAtUtc = new Date(scannedMs).toISOString();
  const digest = createHash("sha256")
    .update(JSON.stringify([input.version, scannedAtUtc, orderedChecks])).digest("hex");
  const scanId = `${digest.slice(0, 8)}-${digest.slice(8, 12)}-4${digest.slice(13, 16)}-` +
    `${"89ab"[parseInt(digest[16], 16) & 3]}${digest.slice(17, 20)}-${digest.slice(20, 32)}`;
  // Final strict validation (version pattern, window, coverage
  // recompute/mismatch, not-assessed-only codes) on the summary.
  return validateSentinelReport({
    schemaVersion: 1,
    scanId,
    agentVersion: input.version,
    scannedAtUtc,
    coverage: input.coverage,
    checks: orderedChecks,
  }, opts);
}

// Accept either wire format; always return the canonical summary.
export function normalizeSentinelReport(input, opts = {}) {
  return isSentinelCliReport(input)
    ? adaptSentinelCliReport(input, opts)
    : validateSentinelReport(input, opts);
}

export function summarizeSentinelChecks(checks) {
  const counts = { observed: 0, review: 0, not_assessed: 0 };
  for (const code of Object.keys(checks || {})) {
    if (counts[checks[code]] !== undefined) counts[checks[code]]++;
  }
  return counts;
}
