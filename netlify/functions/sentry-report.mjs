// DeviceKnight PC check — validator for Sentinel/Sentry summaries.
// schemaVersion 1 = legacy manual Sentinel summary (14 codes, kept so
// stored reports and the session paste endpoint keep working).
// schemaVersion 2 = automatic this-PC check run by the DeviceKnight
// scanner shortcut (expanded codes + bounded numeric metrics only).
// schemaVersion 3 = deep threat check (deep section).
// schemaVersion 4 = v3 + deep.firewall (profiles/service/network
// profile/flagged rules + results of owner-approved firewall fixes).
// schemaVersion 5 = v4 + deep.backup + deep.tuneup (paid Knight:
// backup check + tune-up report; metadata only, no file names).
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
import { BadInput, isValidIp, isValidMac } from "./validate.mjs";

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
// v3 additions: deep PC threat check (paid/pilot). Heuristic flags are
// "worth a look" only — keylogger/tracking/malware stay not_assessed.
export const SENTINEL_V3_EXTRA_CODES = [
  "DK-PERSIST-TASKS", "DK-PERSIST-SERVICES", "DK-PERSIST-WMI",
  "DK-SUSPICIOUS-PROC", "DK-DEF-CLOUD", "DK-DEF-FULLSCAN",
  "DK-HOSTS", "DK-PROXY", "DK-DNS", "DK-ASSISTIVE",
];
export const SENTINEL_V3_CHECK_CODES = [
  ...SENTINEL_V2_CHECK_CODES.slice(0, -3),
  ...SENTINEL_V3_EXTRA_CODES,
  ...SENTINEL_V2_CHECK_CODES.slice(-3),
];
// v4 additions: firewall check (paid/pilot). Flagged rule names are
// bounded (<=60, no paths) in deep.firewall; metrics are counts only.
export const SENTINEL_V4_EXTRA_CODES = [
  "DK-FW-RULES", "DK-FW-LOGGING", "DK-NET-PROFILE", "DK-FW-SERVICE",
];
export const SENTINEL_V4_CHECK_CODES = [
  ...SENTINEL_V3_CHECK_CODES.slice(0, -3),
  ...SENTINEL_V4_EXTRA_CODES,
  ...SENTINEL_V3_CHECK_CODES.slice(-3),
];
export const SENTINEL_V4_METRIC_KEYS = [
  "fwAllowAnyCount", "fwFlaggedRuleCount", "fwRemoteRuleCount",
];
// v5 additions: backup check + tune-up report (paid/pilot).
export const SENTINEL_V5_EXTRA_CODES = [
  "DK-BACKUP", "DK-DISK-SPACE", "DK-DUP-AV", "DK-STARTUP-HEAVY",
];
export const SENTINEL_V5_CHECK_CODES = [
  ...SENTINEL_V4_CHECK_CODES.slice(0, -3),
  ...SENTINEL_V5_EXTRA_CODES,
  ...SENTINEL_V4_CHECK_CODES.slice(-3),
];
export const SENTINEL_V5_METRIC_KEYS = [
  "backupLastVerifiedAgeDays", "diskFreePercent", "antivirusCount",
  "startupHeavyCount",
];
// Tune-up fix vocabulary: only disabling a startup item is directly
// requestable (reversible via StartupApproved, snapshot on PC);
// enable-startup exists solely as its undo. Temp clearing and
// antivirus removal are recommendations only — never queued.
export const TUNEUP_FIX_ACTIONS = ["disable-startup", "enable-startup"];
export const TUNEUP_REQUESTABLE_ACTIONS = ["disable-startup"];
export const BACKUP_PROVIDERS = ["onedrive", "google-drive", "dropbox"];
// Firewall fix vocabulary. Only the first four actions are directly
// requestable from the dashboard (and only against a current
// finding); the inverse actions exist solely so an applied fix can
// be undone. The scanner reports results for either set.
export const FIREWALL_FIX_ACTIONS = [
  "enable-profile", "disable-profile", "enable-logging", "disable-logging",
  "set-network-private", "set-network-public", "disable-rule", "enable-rule",
];
export const FIREWALL_REQUESTABLE_ACTIONS = [
  "enable-profile", "enable-logging", "set-network-private", "disable-rule",
];
export const FIREWALL_PROFILES = ["domain", "private", "public"];
export const SENTINEL_V3_METRIC_KEYS = [
  "scheduledTaskCount", "serviceCount", "wmiConsumerCount",
  "suspiciousProcessCount", "remoteRunningCount",
  "defenderFullScanAgeDays", "hostsEntryCount", "hostsFlaggedCount",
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
  fwAllowAnyCount: 10000, fwFlaggedRuleCount: 10000, fwRemoteRuleCount: 10000,
  backupLastVerifiedAgeDays: 3650, diskFreePercent: 100,
  antivirusCount: 20, startupHeavyCount: 100,
  scheduledTaskCount: 10000, serviceCount: 10000, wmiConsumerCount: 1000,
  suspiciousProcessCount: 100, remoteRunningCount: 100,
  defenderFullScanAgeDays: 3650, hostsEntryCount: 100000, hostsFlaggedCount: 100000,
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
  "DK-PERSIST-TASKS": "Scheduled tasks that start programs",
  "DK-PERSIST-SERVICES": "Background services",
  "DK-PERSIST-WMI": "WMI persistence",
  "DK-SUSPICIOUS-PROC": "Suspicious running programs",
  "DK-DEF-CLOUD": "Defender cloud protection",
  "DK-DEF-FULLSCAN": "Defender full scan recency",
  "DK-HOSTS": "Hosts file redirects",
  "DK-PROXY": "Proxy settings",
  "DK-DNS": "DNS settings",
  "DK-ASSISTIVE": "Accessibility tools (neutral listing)",
  "DK-FW-RULES": "Firewall rules worth a look",
  "DK-FW-LOGGING": "Firewall logging",
  "DK-NET-PROFILE": "Network type (private/public)",
  "DK-FW-SERVICE": "Windows Firewall service",
  "DK-BACKUP": "Backup / sync last verified",
  "DK-DISK-SPACE": "System drive free space",
  "DK-DUP-AV": "Duplicate antivirus",
  "DK-STARTUP-HEAVY": "Heavy startup programs",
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

// Date.parse silently rolls impossible dates over (2026-02-31 becomes
// Mar 3), so verify the calendar components round-trip exactly.
// Returns epoch ms, or NaN for an impossible date/time. The offset
// (CLI format) is applied by Date.parse after the local components
// are proven real.
const DATE_TIME_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,7})?(Z|[+-]\d{2}:\d{2})$/;
export function parseScanTimeStrict(value) {
  const m = typeof value === "string" ? DATE_TIME_RE.exec(value) : null;
  if (!m) return NaN;
  const [, y, mo, d, h, mi, s] = m.map(Number);
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 59) return NaN;
  const check = new Date(Date.UTC(y, mo - 1, d, h, mi, s));
  if (check.getUTCFullYear() !== y || check.getUTCMonth() !== mo - 1 ||
      check.getUTCDate() !== d || check.getUTCHours() !== h ||
      check.getUTCMinutes() !== mi || check.getUTCSeconds() !== s) return NaN;
  if (m[8] !== "Z") {
    const [oh, om] = m[8].slice(1).split(":").map(Number);
    if (oh > 14 || om > 59) return NaN;
  }
  return Date.parse(value);
}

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

function validateMetrics(input, keysWanted = SENTINEL_METRIC_KEYS) {
  if (!isPlainObject(input)) bad("invalid sentinel metrics");
  const keys = Object.keys(input);
  if (keys.length !== keysWanted.length ||
      !keysWanted.every((k) => k in input)) bad("invalid sentinel metrics");
  const metrics = {};
  for (const key of keysWanted) {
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
  if (out.mac && !isValidMac(out.mac)) bad("invalid pc mac");
  // Octets must be real (999.999.999.999 is not an address); IPv6 ok.
  if (out.ip && !isValidIp(out.ip)) bad("invalid pc ip");
  // Placeholder serials from OEMs are not identity.
  if (out.serial && /^(to be filled.*|default string|none|n\/a|0+)$/i.test(out.serial)) out.serial = null;
  return out;
}


// --- Deep threat check (v3) strict bounded validator ---
const DEEP_REASONS = ["unsigned","temp-path","profile-path","network-listener","recently-created","no-window"];
const DEEP_NAME_RE = /^[^\u0000-\u001f\u007f\\/]{1,60}$/;
function deepCount(v, max) {
  if (v === null || v === undefined) return null;
  if (!Number.isInteger(v) || v < 0 || v > max) bad("invalid deep count");
  return v;
}
function deepBool(v) {
  if (v === null || v === undefined) return null;
  if (typeof v !== "boolean") bad("invalid deep boolean");
  return v;
}
function deepNames(v) {
  if (!Array.isArray(v) || v.length > 10) bad("invalid deep names");
  for (const n of v) if (typeof n !== "string" || !DEEP_NAME_RE.test(n)) bad("invalid deep name");
  return [...v];
}
function exactKeys(obj, keys, msg) {
  if (!isPlainObject(obj)) bad(msg);
  const ks = Object.keys(obj);
  if (ks.length !== keys.length || !keys.every((k) => k in obj)) bad(msg);
}
const FW_DEFAULTS = ["block", "allow", "not-configured"];
const FW_FLAG_REASONS = ["allow-any", "temp-appdata", "remote-tool"];
const FW_FIX_RESULTS = ["applied", "failed", "needs-admin", "skipped"];
const FW_FIX_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
// Target shape depends on the action: a profile name, "home" for the
// network-type switch, or a bounded rule name (never a path).
export function validFirewallTarget(action, target) {
  if (typeof target !== "string") return false;
  if (["enable-profile", "disable-profile", "enable-logging", "disable-logging"].includes(action)) {
    return FIREWALL_PROFILES.includes(target);
  }
  if (action === "set-network-private" || action === "set-network-public") return target === "home";
  if (action === "disable-rule" || action === "enable-rule") return DEEP_NAME_RE.test(target);
  return false;
}
function fwDefault(v) {
  if (v === null || v === undefined) return null;
  if (!FW_DEFAULTS.includes(v)) bad("invalid firewall default action");
  return v;
}
export function validateFirewall(input) {
  exactKeys(input, ["profiles", "serviceRunning", "networkProfile", "rules", "fixes"],
    "invalid firewall section");
  exactKeys(input.profiles, FIREWALL_PROFILES, "invalid firewall profiles");
  const profiles = {};
  for (const name of FIREWALL_PROFILES) {
    const prof = input.profiles[name];
    exactKeys(prof, ["enabled", "defaultInbound", "defaultOutbound", "logging"],
      "invalid firewall profile");
    profiles[name] = {
      enabled: deepBool(prof.enabled),
      defaultInbound: fwDefault(prof.defaultInbound),
      defaultOutbound: fwDefault(prof.defaultOutbound),
      logging: deepBool(prof.logging),
    };
  }
  if (input.networkProfile !== null &&
      !["private", "public", "domain", "mixed"].includes(input.networkProfile)) {
    bad("invalid firewall network profile");
  }
  exactKeys(input.rules, ["inboundAllow", "allowAny", "tempAppdata", "remoteTools", "flagged"],
    "invalid firewall rules");
  if (!Array.isArray(input.rules.flagged) || input.rules.flagged.length > 10) {
    bad("invalid firewall flagged rules");
  }
  const flagged = input.rules.flagged.map((r) => {
    exactKeys(r, ["name", "reason"], "invalid firewall flagged rule");
    if (typeof r.name !== "string" || !DEEP_NAME_RE.test(r.name)) bad("invalid firewall rule name");
    if (!FW_FLAG_REASONS.includes(r.reason)) bad("invalid firewall flag reason");
    return { name: r.name, reason: r.reason };
  });
  if (!Array.isArray(input.fixes) || input.fixes.length > 10) bad("invalid firewall fixes");
  const seenFixIds = new Set();
  const fixes = input.fixes.map((f) => {
    exactKeys(f, ["id", "action", "target", "result", "prev"], "invalid firewall fix");
    if (typeof f.id !== "string" || !FW_FIX_ID_RE.test(f.id)) bad("invalid firewall fix id");
    if (seenFixIds.has(f.id)) bad("duplicate firewall fix id");
    seenFixIds.add(f.id);
    if (!FIREWALL_FIX_ACTIONS.includes(f.action)) bad("invalid firewall fix action");
    if (!validFirewallTarget(f.action, f.target)) bad("invalid firewall fix target");
    if (!FW_FIX_RESULTS.includes(f.result)) bad("invalid firewall fix result");
    // prev = the setting before the fix, so undo can restore exactly
    // it. Boolean, bounded path-free string, or null (unknown).
    if (f.prev !== null && typeof f.prev !== "boolean" &&
        (typeof f.prev !== "string" || !DEEP_NAME_RE.test(f.prev))) {
      bad("invalid firewall fix prev");
    }
    return { id: f.id, action: f.action, target: f.target, result: f.result, prev: f.prev };
  });
  return {
    profiles,
    serviceRunning: deepBool(input.serviceRunning),
    networkProfile: input.networkProfile,
    rules: {
      inboundAllow: deepCount(input.rules.inboundAllow, 10000),
      allowAny: deepCount(input.rules.allowAny, 10000),
      tempAppdata: deepCount(input.rules.tempAppdata, 10000),
      remoteTools: deepCount(input.rules.remoteTools, 10000),
      flagged,
    },
    fixes,
  };
}
export function validateBackup(input) {
  exactKeys(input, ["providers", "fileHistory", "externalDrivePresent", "diskFullRisk"],
    "invalid backup section");
  if (!Array.isArray(input.providers) || input.providers.length > 3) bad("invalid backup providers");
  const seen = new Set();
  const providers = input.providers.map((p) => {
    exactKeys(p, ["name", "label", "present", "running", "lastActivityAgeDays"],
      "invalid backup provider");
    if (!BACKUP_PROVIDERS.includes(p.name) || seen.has(p.name)) bad("invalid backup provider name");
    seen.add(p.name);
    if (typeof p.label !== "string" || !DEEP_NAME_RE.test(p.label)) bad("invalid backup provider label");
    if (typeof p.present !== "boolean") bad("invalid backup provider present");
    return { name: p.name, label: p.label, present: p.present,
      running: deepBool(p.running),
      lastActivityAgeDays: deepCount(p.lastActivityAgeDays, 3650) };
  });
  exactKeys(input.fileHistory, ["enabled", "lastBackupAgeDays"], "invalid file history");
  return { providers,
    fileHistory: { enabled: deepBool(input.fileHistory.enabled),
      lastBackupAgeDays: deepCount(input.fileHistory.lastBackupAgeDays, 3650) },
    externalDrivePresent: deepBool(input.externalDrivePresent),
    diskFullRisk: deepBool(input.diskFullRisk) };
}
export function validateTuneup(input) {
  exactKeys(input, ["startupTotal", "startupHeavy", "diskFreePercent", "diskFreeGb",
    "diskTotalGb", "tempMb", "antivirus", "duplicateAntivirus", "ramGb",
    "diskType", "fixes"], "invalid tuneup section");
  if (!Array.isArray(input.startupHeavy) || input.startupHeavy.length > 10) {
    bad("invalid tuneup startup items");
  }
  const startupHeavy = input.startupHeavy.map((h) => {
    exactKeys(h, ["name", "impact"], "invalid tuneup startup item");
    if (typeof h.name !== "string" || !DEEP_NAME_RE.test(h.name)) bad("invalid startup name");
    if (!["high", "medium"].includes(h.impact)) bad("invalid startup impact");
    return { name: h.name, impact: h.impact };
  });
  if (!Array.isArray(input.antivirus) || input.antivirus.length > 5) bad("invalid antivirus list");
  const antivirus = input.antivirus.map((a) => {
    exactKeys(a, ["name", "active"], "invalid antivirus entry");
    if (typeof a.name !== "string" || !DEEP_NAME_RE.test(a.name)) bad("invalid antivirus name");
    return { name: a.name, active: deepBool(a.active) };
  });
  if (input.diskType !== null && !["ssd", "hdd", "unknown"].includes(input.diskType)) {
    bad("invalid disk type");
  }
  if (!Array.isArray(input.fixes) || input.fixes.length > 10) bad("invalid tuneup fixes");
  const seenFix = new Set();
  const fixes = input.fixes.map((f) => {
    exactKeys(f, ["id", "action", "target", "result", "prev"], "invalid tuneup fix");
    if (typeof f.id !== "string" || !FW_FIX_ID_RE.test(f.id)) bad("invalid tuneup fix id");
    if (seenFix.has(f.id)) bad("duplicate tuneup fix id");
    seenFix.add(f.id);
    if (!TUNEUP_FIX_ACTIONS.includes(f.action)) bad("invalid tuneup fix action");
    if (typeof f.target !== "string" || !DEEP_NAME_RE.test(f.target)) bad("invalid tuneup fix target");
    if (!FW_FIX_RESULTS.includes(f.result)) bad("invalid tuneup fix result");
    if (f.prev !== null && typeof f.prev !== "boolean") bad("invalid tuneup fix prev");
    return { id: f.id, action: f.action, target: f.target, result: f.result, prev: f.prev };
  });
  return {
    startupTotal: deepCount(input.startupTotal, 1000),
    startupHeavy,
    diskFreePercent: deepCount(input.diskFreePercent, 100),
    diskFreeGb: deepCount(input.diskFreeGb, 100000),
    diskTotalGb: deepCount(input.diskTotalGb, 100000),
    tempMb: deepCount(input.tempMb, 10000000),
    antivirus,
    duplicateAntivirus: deepBool(input.duplicateAntivirus),
    ramGb: deepCount(input.ramGb, 1024),
    diskType: input.diskType,
    fixes,
  };
}
export function validateDeep(input, schemaVersion = 3) {
  const deepKeys = ["persistence","remoteTools","suspiciousProcesses","defender","hosts","proxy","dns","assistiveTools","defenderScan"];
  exactKeys(input, schemaVersion >= 5 ? [...deepKeys, "firewall", "backup", "tuneup"]
    : schemaVersion >= 4 ? [...deepKeys, "firewall"] : deepKeys, "invalid deep section");
  exactKeys(input.persistence, ["runKeys","startupFolder","scheduledTasks","services","wmiConsumers","flagged"], "invalid deep persistence");
  exactKeys(input.defender, ["cloudProtection","fullScanAgeDays"], "invalid deep defender");
  exactKeys(input.hosts, ["entries","flagged"], "invalid deep hosts");
  exactKeys(input.proxy, ["enabled"], "invalid deep proxy");
  exactKeys(input.dns, ["mode"], "invalid deep dns");
  exactKeys(input.defenderScan, ["ran","result"], "invalid deep defender scan");
  if (!Array.isArray(input.remoteTools) || input.remoteTools.length > 10) bad("invalid deep remote tools");
  const remoteTools = input.remoteTools.map((t) => {
    exactKeys(t, ["name","status"], "invalid deep remote tool");
    if (typeof t.name !== "string" || !DEEP_NAME_RE.test(t.name)) bad("invalid deep remote tool name");
    if (!["installed","running","both"].includes(t.status)) bad("invalid deep remote tool status");
    return { name: t.name, status: t.status };
  });
  if (!Array.isArray(input.suspiciousProcesses) || input.suspiciousProcesses.length > 10) bad("invalid deep suspicious");
  const suspiciousProcesses = input.suspiciousProcesses.map((p) => {
    exactKeys(p, ["name","reasons"], "invalid deep suspicious process");
    if (typeof p.name !== "string" || !DEEP_NAME_RE.test(p.name)) bad("invalid deep suspicious name");
    if (!Array.isArray(p.reasons) || p.reasons.length < 1 || p.reasons.length > 6 ||
        p.reasons.some((r) => !DEEP_REASONS.includes(r))) bad("invalid deep suspicious reasons");
    return { name: p.name, reasons: [...p.reasons] };
  });
  if (input.dns.mode !== null && !["dhcp","custom","mixed"].includes(input.dns.mode)) bad("invalid deep dns mode");
  if (typeof input.defenderScan.ran !== "boolean") bad("invalid deep defender scan");
  const result = input.defenderScan.result;
  if (input.defenderScan.ran
      ? !["completed","threats-found","failed","timeout"].includes(result)
      : result !== null) bad("invalid deep defender scan result");
  return {
    persistence: {
      runKeys: deepCount(input.persistence.runKeys, 1000),
      startupFolder: deepCount(input.persistence.startupFolder, 1000),
      scheduledTasks: deepCount(input.persistence.scheduledTasks, 10000),
      services: deepCount(input.persistence.services, 10000),
      wmiConsumers: deepCount(input.persistence.wmiConsumers, 1000),
      flagged: deepNames(input.persistence.flagged),
    },
    remoteTools, suspiciousProcesses,
    defender: { cloudProtection: deepBool(input.defender.cloudProtection),
      fullScanAgeDays: deepCount(input.defender.fullScanAgeDays, 3650) },
    hosts: { entries: deepCount(input.hosts.entries, 100000),
      flagged: deepCount(input.hosts.flagged, 100000) },
    proxy: { enabled: deepBool(input.proxy.enabled) },
    dns: { mode: input.dns.mode },
    assistiveTools: deepNames(input.assistiveTools),
    defenderScan: { ran: input.defenderScan.ran, result },
    ...(schemaVersion >= 4 ? { firewall: validateFirewall(input.firewall) } : {}),
    ...(schemaVersion >= 5 ? { backup: validateBackup(input.backup),
      tuneup: validateTuneup(input.tuneup) } : {}),
  };
}

// Validate + sanitize a Sentinel summary. Returns a fresh summary-only
// object in canonical field/code order; throws BadInput (400) on any
// schema violation. `enforceWindow:false` is for re-reading stored
// reports, whose scan time legitimately ages past the ingest window.
export function validateSentinelReport(input, { now = Date.now(), enforceWindow = true } = {}) {
  if (!isPlainObject(input)) bad("invalid sentinel report");
  if (![1, 2, 3, 4, 5].includes(input.schemaVersion)) bad("unsupported sentinel schema version");
  const fields = input.schemaVersion >= 2 ? REPORT_FIELDS_V2 : REPORT_FIELDS_V1;
  const codes = input.schemaVersion === 5 ? SENTINEL_V5_CHECK_CODES
    : input.schemaVersion === 4 ? SENTINEL_V4_CHECK_CODES
    : input.schemaVersion === 3 ? SENTINEL_V3_CHECK_CODES
    : input.schemaVersion === 2 ? SENTINEL_V2_CHECK_CODES : SENTINEL_CHECK_CODES;
  const keys = Object.keys(input);
  const allowed = input.schemaVersion >= 3 ? [...fields, "identity", "deep"]
    : input.schemaVersion === 2 ? [...fields, "identity"] : fields;
  if (!fields.every((f) => f in input) || keys.some((k) => !allowed.includes(k))) {
    bad("invalid sentinel report fields");
  }
  if (typeof input.scanId !== "string" || !SCAN_ID_RE.test(input.scanId)) bad("invalid sentinel scan id");
  if (typeof input.agentVersion !== "string" || input.agentVersion.length > 32 ||
      !AGENT_VERSION_RE.test(input.agentVersion)) bad("invalid sentinel agent version");
  if (typeof input.scannedAtUtc !== "string" || input.scannedAtUtc.length > 35 ||
      !UTC_RE.test(input.scannedAtUtc)) bad("invalid sentinel scan time");
  const scannedMs = parseScanTimeStrict(input.scannedAtUtc);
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
  if (input.schemaVersion >= 2) {
    out.metrics = validateMetrics(input.metrics,
      input.schemaVersion === 5 ? [...SENTINEL_METRIC_KEYS, ...SENTINEL_V3_METRIC_KEYS, ...SENTINEL_V4_METRIC_KEYS, ...SENTINEL_V5_METRIC_KEYS]
      : input.schemaVersion === 4 ? [...SENTINEL_METRIC_KEYS, ...SENTINEL_V3_METRIC_KEYS, ...SENTINEL_V4_METRIC_KEYS]
      : input.schemaVersion === 3 ? [...SENTINEL_METRIC_KEYS, ...SENTINEL_V3_METRIC_KEYS] : SENTINEL_METRIC_KEYS);
    const identity = validatePcIdentity(input.identity);
    if (identity) out.identity = identity;
  }
  if (input.schemaVersion >= 3) {
    if (!("deep" in input)) bad("invalid deep section");
    out.deep = validateDeep(input.deep, input.schemaVersion);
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
  const scannedMs = parseScanTimeStrict(input.scannedAtUtc);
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
