// DeviceKnight paid PC features (Dec 31): scam guard diff, backup
// check assessment, tune-up assessment, household PC census verdicts.
// Pure functions over validated sentinel history. Honest language is
// structural: verdicts are guidance with dated evidence, never
// "safe / protected / backed up / scam-proof" absolutes.

// --- Scam guard -------------------------------------------------
// A remote-access tool that newly appears, or was installed and is
// now running, since the previous PC check is the classic leftover
// of a tech-support scam. Diff latest vs the report before it.
// First report ever = baseline, no alert (nothing to diff against).
const normTool = (n) => String(n || "").toLowerCase()
  .replace(/\b(version|v)?\s*\d+(\.\d+)*\b/g, " ").replace(/[^a-z0-9]+/g, " ").trim();
const isRunning = (t) => t?.status === "running" || t?.status === "both";

export function scamGuardAlerts(history, acked = []) {
  const reports = (Array.isArray(history) ? history : [])
    .filter((r) => r && r.deep && Array.isArray(r.deep.remoteTools));
  if (reports.length < 2) return [];
  const latest = reports.at(-1);
  const prev = reports.at(-2);
  // Only diff reports from the same PC when identity is known; a
  // different household PC's first check must not alert against
  // another PC's tool list. Unknown identity on either side: still
  // diff (single-PC homes are the common case) — flagged in copy.
  const macOf = (r) => String(r.identity?.mac || "").replace(/[^0-9a-f]/gi, "").toLowerCase();
  if (macOf(latest) && macOf(prev) && macOf(latest) !== macOf(prev)) return [];
  const before = new Map(prev.deep.remoteTools.map((t) => [normTool(t.name), t]));
  const ackSet = new Set((Array.isArray(acked) ? acked : [])
    .map((a) => `${a?.scanId}|${normTool(a?.name)}`));
  const alerts = [];
  for (const tool of latest.deep.remoteTools) {
    const key = normTool(tool.name);
    if (!key) continue;
    const prior = before.get(key);
    let kind = null;
    if (!prior) kind = isRunning(tool) ? "new-running" : "new";
    else if (!isRunning(prior) && isRunning(tool)) kind = "now-running";
    if (!kind) continue;
    if (ackSet.has(`${latest.scanId}|${key}`)) continue;
    alerts.push({
      name: String(tool.name).slice(0, 60), kind,
      status: tool.status, scanId: latest.scanId,
      at: latest.receivedAt || latest.scannedAtUtc || null,
      previousAt: prev.receivedAt || prev.scannedAtUtc || null,
    });
  }
  return alerts.slice(0, 10);
}

// --- Backup check assessment ------------------------------------
// "Last verified" = the most recent evidence a backup/sync was
// active. Checking is not backing up; a sync folder being present
// does not prove any particular file is in it.
export function backupAssessment(backup) {
  if (!backup) return null;
  const providers = Array.isArray(backup.providers) ? backup.providers : [];
  const active = providers.filter((p) => p.present && p.running === true);
  const present = providers.filter((p) => p.present);
  const ages = [];
  for (const p of present) {
    if (Number.isFinite(p.lastActivityAgeDays)) ages.push(p.lastActivityAgeDays);
  }
  if (backup.fileHistory?.enabled && Number.isFinite(backup.fileHistory.lastBackupAgeDays)) {
    ages.push(backup.fileHistory.lastBackupAgeDays);
  }
  const lastVerifiedAgeDays = ages.length ? Math.min(...ages) : null;
  let status = "review";
  let headline;
  if (active.length && lastVerifiedAgeDays !== null && lastVerifiedAgeDays <= 7) {
    status = "observed";
    headline = `Backup/sync last verified active ${lastVerifiedAgeDays === 0 ? "today" : lastVerifiedAgeDays + " day(s) ago"} (${active.map((p) => p.label).join(", ")} running). That verifies the service is working — not that every file is in it.`;
  } else if (present.length || backup.fileHistory?.enabled) {
    headline = "A backup/sync service is present but we could not verify it is actively syncing in the last week. Open it and check for a paused, full, or signed-out warning.";
  } else {
    headline = "No backup or sync service was found running on this PC. If it died tonight, photos and documents on it would likely be gone. This check does not back anything up — it only reports what we could verify.";
  }
  if (backup.diskFullRisk) {
    headline += " The system drive is nearly full, which can silently stop sync and backups.";
  }
  return { status, headline, lastVerifiedAgeDays,
    activeProviders: active.map((p) => p.name),
    presentProviders: present.map((p) => p.name) };
}

// --- Tune-up assessment -----------------------------------------
export function tuneupAssessment(tuneup) {
  if (!tuneup) return null;
  const findings = [];
  if (Number.isFinite(tuneup.startupTotal) && tuneup.startupTotal > 20) {
    findings.push(`${tuneup.startupTotal} programs start with Windows — that is a lot, and it slows every sign-in.`);
  }
  const heavy = Array.isArray(tuneup.startupHeavy) ? tuneup.startupHeavy : [];
  if (heavy.length) {
    findings.push(`Heavy startup items: ${heavy.map((h) => h.name).join(", ")}. You can approve disabling one below; undo is available.`);
  }
  if (tuneup.duplicateAntivirus) {
    findings.push("More than one antivirus is active. They fight each other and slow the PC — keep one, remove the other (we recommend, we never uninstall for you).");
  }
  if (Number.isFinite(tuneup.diskFreePercent) && tuneup.diskFreePercent < 15) {
    findings.push(`Only ${tuneup.diskFreePercent}% of the system drive is free (${tuneup.diskFreeGb ?? "?"} GB). Windows, updates, and sync all struggle below about 15% free. We never delete your files.`);
  }
  if (Number.isFinite(tuneup.tempMb) && tuneup.tempMb >= 1024) {
    findings.push(`About ${(tuneup.tempMb / 1024).toFixed(1)} GB of temporary files. Windows Storage settings can clear these safely.`);
  }
  // Honest hardware verdict: software fixes cannot fix old hardware.
  let hardware = null;
  if (tuneup.diskType === "hdd") {
    hardware = "This PC still uses a spinning hard drive. That alone makes it feel slow; an SSD upgrade (or a newer PC) helps more than any tune-up.";
  } else if (Number.isFinite(tuneup.ramGb) && tuneup.ramGb <= 4) {
    hardware = `This PC has ${tuneup.ramGb} GB of memory, which is tight for modern Windows. A memory upgrade or newer PC helps more than software tweaks.`;
  } else if (tuneup.diskType === "ssd" && Number.isFinite(tuneup.ramGb) && tuneup.ramGb >= 8) {
    hardware = "Hardware looks reasonable (SSD, enough memory) — slowness here is likely software, which the items above can address.";
  }
  return { findings, hardware,
    status: findings.length ? "review" : "observed" };
}

// --- Household PC census ----------------------------------------
// One plain verdict per PC that has run a PC check, plus network
// computers never checked. Guidance, not a guarantee.
function osClass(os) {
  const s = String(os || "");
  if (/windows 11/i.test(s)) return "win11";
  if (/windows 10/i.test(s)) return "win10";
  if (/windows (8|7|vista|xp)/i.test(s)) return "legacy";
  if (/windows/i.test(s)) return "windows-unknown";
  return "unknown";
}
export function pcVerdict(report) {
  const checks = report?.checks || {};
  const metrics = report?.metrics || {};
  const os = report?.identity?.operatingSystem || "";
  const cls = osClass(os);
  const avOff = checks["DK-DEF-AV"] === "review" || checks["DK-DEF-RT"] === "review";
  const sigAge = metrics.defenderSignatureAgeDays;
  const updAge = metrics.windowsUpdateAgeDays;
  const reasons = [];
  let verdict;
  if (cls === "legacy") {
    verdict = "retire";
    reasons.push(`${os || "This Windows version"} no longer receives security updates. Do not use it for banking or email; retire it or keep it offline.`);
  } else if (avOff && Number.isFinite(updAge) && updAge > 180) {
    verdict = "retire";
    reasons.push("Antivirus is off and Windows has not updated in over 6 months. Fix both before trusting it with accounts — or retire it.");
  } else if (cls === "win10" && !(Number.isFinite(updAge) && updAge <= 45)) {
    verdict = "email-only";
    reasons.push("Free Windows 10 support ended October 2025 and updates are not arriving. Fine for email and browsing with care; avoid banking until upgraded to Windows 11 or enrolled in Extended Security Updates (ESU).");
  } else if (avOff || (Number.isFinite(sigAge) && sigAge > 14) ||
             (Number.isFinite(updAge) && updAge > 90)) {
    verdict = "email-only";
    if (avOff) reasons.push("Antivirus/real-time protection is off — turn it on before banking.");
    if (Number.isFinite(sigAge) && sigAge > 14) reasons.push(`Antivirus definitions are ${sigAge} days old.`);
    if (Number.isFinite(updAge) && updAge > 90) reasons.push(`Last Windows update was ${updAge} days ago.`);
  } else if (cls === "win11" || cls === "win10") {
    verdict = "banking";
    reasons.push(cls === "win10"
      ? "Windows 10, but updates are still arriving (likely ESU) and antivirus looks current. OK for banking for now — plan the Windows 11 move."
      : "Supported Windows, antivirus on, updates reasonably current. OK for banking based on these checks — guidance, not a guarantee.");
  } else {
    verdict = "unknown";
    reasons.push("We could not tell which Windows this runs. Run a fresh scan on it for a verdict.");
  }
  return { verdict, reasons };
}

const pcKey = (r) => {
  const mac = String(r?.identity?.mac || "").replace(/[^0-9a-f]/gi, "").toLowerCase();
  if (mac.length >= 12) return "mac:" + mac;
  const serial = String(r?.identity?.serial || "").trim().toLowerCase();
  if (serial) return "serial:" + serial;
  return "model:" + [r?.identity?.manufacturer, r?.identity?.model,
    r?.identity?.operatingSystem].join("|").toLowerCase();
};

export function pcCensus(history, devices = []) {
  const latestByPc = new Map();
  for (const r of Array.isArray(history) ? history : []) {
    if (!r || !r.checks) continue;
    latestByPc.set(pcKey(r), r); // history is oldest-first; last wins
  }
  const pcs = [...latestByPc.values()].map((r) => {
    const { verdict, reasons } = pcVerdict(r);
    const label = [r.identity?.manufacturer, r.identity?.model]
      .filter(Boolean).join(" ") || "Windows PC";
    return { label: label.slice(0, 80),
      operatingSystem: r.identity?.operatingSystem || null,
      verdict, reasons,
      lastCheckedAt: r.receivedAt || r.scannedAtUtc || null,
      mac: r.identity?.mac || null };
  });
  // Network computers with no PC check: honest "not checked" rows.
  const checkedMacs = new Set(pcs.map((p) => String(p.mac || "")
    .replace(/[^0-9a-f]/gi, "").toLowerCase()).filter(Boolean));
  for (const d of Array.isArray(devices) ? devices : []) {
    const type = `${d?.type || d?.device_type || ""} ${d?.friendly_name || d?.name || ""}`;
    if (!/computer|windows|laptop|desktop/i.test(type)) continue;
    const mac = String(d?.mac || "").replace(/[^0-9a-f]/gi, "").toLowerCase();
    if (mac && checkedMacs.has(mac)) continue;
    pcs.push({ label: String(d.owner_name || d.friendly_name || d.name || "Computer").slice(0, 80),
      operatingSystem: d.operatingSystem || null, verdict: "not-checked",
      reasons: ["Seen on your network, but DeviceKnight has not run a PC check on it. Click the desktop shortcut on that PC for a verdict."],
      lastCheckedAt: null, mac: d.mac || null });
  }
  return pcs.slice(0, 25);
}
