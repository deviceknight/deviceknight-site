// DeviceKnight API. Session cookie is the only dashboard credential;
// household codes in URLs/bodies grant nothing. Legacy claim/upload are
// DISABLED by default (DK-201) and only run when LEGACY_CLAIM=on is set
// explicitly by the operator for a controlled migration window.
import { BadInput, LIMITS, validateRegister, validateInventory, publicRecord, cleanStr, validEmail, isValidIp } from "./validate.mjs";
import {
  requestLogin, verifyLoginToken, newHouseholdCode, createSession, sessionHome,
  destroySession, sessionCookie, clearCookie, cookieToken, issueUploadToken,
  ensureUploadToken, homeForUploadToken, hashToken, smtpConfigured, findHomesByEmail, sendMail,
} from "./auth.mjs";
import { hashPassword, verifyPassword, passwordProblem, hasPassword } from "./password.mjs";
import { analyzeDevices, summarize } from "./sentry.mjs";
import { validateSentinelReport, normalizeSentinelReport, SENTINEL_REPORT_MAX_BYTES,
  FIREWALL_FIX_ACTIONS, FIREWALL_REQUESTABLE_ACTIONS, validFirewallTarget,
  TUNEUP_FIX_ACTIONS, TUNEUP_REQUESTABLE_ACTIONS } from "./sentry-report.mjs";
import { scamGuardAlerts, backupAssessment, tuneupAssessment, pcCensus } from "./knight-pc.mjs";
import { randomBytes } from "node:crypto";
import { assessFirmware } from "./firmware.mjs";
import { diffDevices, appendEvents, proofReport, SCAN_HISTORY_CAP, deviceIdentity, mergeKnownIdentities } from "./changes.mjs";
import { makeConfirmation, applyConfirmations, pruneConfirmations, pcConfirmationState, CONFIRM_CAP } from "./confirmations.mjs";
import { planOf, defaultPlan, hasPaidFeatures, stripDeviceForFree, attentionCounts, UPGRADE_COPY } from "./plan.mjs";
import { applyDeviceOverrides, cleanOverrides, cleanOwnerName, normalizeDeviceType, pruneOverrides } from "./device-overrides.mjs";

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...headers },
  });
const fail = (status, error) => json({ error }, status);
// PC check (Sentinel/Sentry summary): stored on the home record as
// summary only (validated codes/statuses/metrics + receipt time),
// capped at 20. Two ingest paths, same strict validator:
//  - sentinel-upload: the scanner shortcut sends the automatic
//    this-PC check with the pairing/upload token. Credential scope,
//    honestly: that token is write-only — inventory upload + PC-check
//    summary write for its own home. It grants no dashboard/read
//    access. Pairing/revocation hardening remains pre-launch work.
//  - sentinel-report: legacy session-bound manual paste (kept for
//    compatibility; removed from the customer UI Dec 30).
const SENTINEL_HISTORY_CAP = 20;
function sentinelHistory(rec) {
  const list = Array.isArray(rec?.sentinelReports) ? rec.sentinelReports : [];
  const out = [];
  for (const entry of list.slice(-SENTINEL_HISTORY_CAP)) {
    try {
      const { receivedAt, ...summaryOnly } = entry || {};
      const summary = validateSentinelReport(summaryOnly, { enforceWindow: false });
      out.push({ ...summary, receivedAt: typeof entry.receivedAt === "string" ? entry.receivedAt : null });
    } catch { /* drop anything that no longer validates */ }
  }
  return out;
}
const sentinelLatest = (rec) => sentinelHistory(rec).at(-1) || null;
// Firewall fixes (owner-approved, recommend-first): the dashboard
// queues a fix only against a current finding in the latest report;
// the queue entry + requestedAt is the consent record. The scanner
// picks queued fixes up via scanner-tasks, snapshots on the PC, and
// reports results in the next v4 report's deep.firewall.fixes.
// Inverse actions are never directly requestable — they are queued
// only as an undo of an applied fix whose prev value proves the
// inverse restores the earlier setting.
const FW_QUEUE_CAP = 10;
const FW_LOG_CAP = 50;
const fwFixId = () => randomBytes(12).toString("base64url");
function cleanFwQueue(rec) {
  const list = Array.isArray(rec?.firewallFixQueue) ? rec.firewallFixQueue : [];
  return list.filter((e) => e && typeof e.id === "string" && e.id.length <= 64 &&
    FIREWALL_FIX_ACTIONS.includes(e.action) && validFirewallTarget(e.action, e.target))
    .slice(-FW_QUEUE_CAP)
    .map((e) => ({ id: e.id, action: e.action, target: e.target,
      requestedAt: typeof e.requestedAt === "string" ? e.requestedAt : null,
      ...(typeof e.undoOf === "string" ? { undoOf: e.undoOf } : {}) }));
}
function cleanFwLog(rec) {
  const list = Array.isArray(rec?.firewallFixLog) ? rec.firewallFixLog : [];
  return list.filter((e) => e && typeof e.id === "string" && e.id.length <= 64 &&
    FIREWALL_FIX_ACTIONS.includes(e.action) && validFirewallTarget(e.action, e.target) &&
    ["applied", "failed", "needs-admin", "skipped"].includes(e.result))
    .slice(-FW_LOG_CAP)
    .map((e) => ({ id: e.id, action: e.action, target: e.target, result: e.result,
      prev: (typeof e.prev === "boolean" ||
        (typeof e.prev === "string" && e.prev.length <= 60)) ? e.prev : null,
      at: typeof e.at === "string" ? e.at : null,
      ...(typeof e.undoOf === "string" ? { undoOf: e.undoOf } : {}) }));
}
// A fix may be queued only when the latest report shows the finding
// it addresses — no speculative or stale-setting changes.
function firewallFindingMatches(fw, action, target) {
  if (!fw) return false;
  if (action === "enable-profile") return fw.profiles?.[target]?.enabled === false;
  if (action === "enable-logging") return fw.profiles?.[target]?.logging === false;
  if (action === "set-network-private") {
    return fw.networkProfile === "public" || fw.networkProfile === "mixed";
  }
  if (action === "disable-rule") {
    return (fw.rules?.flagged || []).some((r) => r.name === target);
  }
  return false;
}
// Undo is derived server-side from the applied log entry, and only
// when prev proves what the setting was before the fix.
function firewallUndoFor(entry) {
  if (!entry || entry.result !== "applied") return null;
  const { action, target, prev } = entry;
  if (action === "enable-profile" && prev === false) return { action: "disable-profile", target };
  if (action === "enable-logging" && prev === false) return { action: "disable-logging", target };
  if (action === "set-network-private" && prev === "public") {
    return { action: "set-network-public", target: "home" };
  }
  if (action === "disable-rule" && prev === true) return { action: "enable-rule", target };
  return null;
}
// Tune-up fixes (owner-approved, same consent pattern as firewall):
// only disabling a named heavy startup item is requestable, and
// only against the latest report's heavy list. Undo re-enables it.
const validStartupTarget = (t) =>
  typeof t === "string" && /^[^\u0000-\u001f\u007f\\/]{1,60}$/.test(t);
function cleanTuneupQueue(rec) {
  const list = Array.isArray(rec?.tuneupFixQueue) ? rec.tuneupFixQueue : [];
  return list.filter((e) => e && typeof e.id === "string" && e.id.length <= 64 &&
    TUNEUP_FIX_ACTIONS.includes(e.action) && validStartupTarget(e.target))
    .slice(-FW_QUEUE_CAP)
    .map((e) => ({ id: e.id, action: e.action, target: e.target,
      requestedAt: typeof e.requestedAt === "string" ? e.requestedAt : null,
      ...(typeof e.undoOf === "string" ? { undoOf: e.undoOf } : {}) }));
}
function cleanTuneupLog(rec) {
  const list = Array.isArray(rec?.tuneupFixLog) ? rec.tuneupFixLog : [];
  return list.filter((e) => e && typeof e.id === "string" && e.id.length <= 64 &&
    TUNEUP_FIX_ACTIONS.includes(e.action) && validStartupTarget(e.target) &&
    ["applied", "failed", "needs-admin", "skipped"].includes(e.result))
    .slice(-FW_LOG_CAP)
    .map((e) => ({ id: e.id, action: e.action, target: e.target, result: e.result,
      prev: typeof e.prev === "boolean" ? e.prev : null,
      at: typeof e.at === "string" ? e.at : null,
      ...(typeof e.undoOf === "string" ? { undoOf: e.undoOf } : {}) }));
}
function tuneupUndoFor(entry) {
  if (!entry || entry.result !== "applied") return null;
  if (entry.action === "disable-startup" && entry.prev === true) {
    return { action: "enable-startup", target: entry.target };
  }
  return null;
}
// QA pass 2: merge local-PC identity (from PC check) into the matching
// computer device so its detail shows real maker/model/MAC/OS instead
// of "Not reported". SMB-orange softens to informational when the PC
// check shows the private-network firewall on (honest context, still
// listed). Owner confirmation also clears orange (confirmations.mjs).
export function mergePcIdentity(devices, latest) {
  const id = latest?.identity;
  if (!id) return devices;
  const norm = (m) => String(m || "").replace(/[^0-9a-f]/gi, "").toLowerCase();
  let idx = devices.findIndex((d) => id.mac && norm(d.mac) === norm(id.mac));
  if (idx < 0 && id.ip) idx = devices.findIndex((d) => (d.ip || d.address) === id.ip &&
    /computer|windows/i.test(`${d.type || ""} ${d.friendly_name || d.name || ""}`));
  if (idx < 0) idx = devices.findIndex((d) => /computer|windows desktop/i.test(`${d.type || ""} ${d.friendly_name || d.name || ""}`));
  if (idx < 0) return devices;
  const fwPrivateOn = latest.checks?.["DK-FW-PRIVATE"] === "observed";
  return devices.map((d, i) => {
    if (i !== idx) return d;
    let findings = d.findings || [];
    if (fwPrivateOn) findings = findings.map((f) => f.code === "open-port-445" || /SMB file sharing/.test(f.reason || "")
      ? { ...f, severity: "green", reason: "SMB file sharing is open, and this computer's private-network firewall is on. Normal between your own computers.",
          action: "Keep this computer updated and password-protected; never expose SMB to the internet." } : f);
    const status = findings.some((f) => f.severity === "red") ? "red"
      : findings.some((f) => f.severity === "orange") ? "orange" : "green";
    return { ...d, findings, status,
      manufacturer: d.manufacturer || d.vendor || id.manufacturer || undefined,
      model: d.model || id.model || undefined,
      serial: d.serial || d.serialNumber || id.serial || undefined,
      mac: d.mac || id.mac || undefined,
      operatingSystem: id.operatingSystem || undefined };
  });
}
// Plan gating is server-enforced here: a free account's response is
// stripped of status/findings/firmware/PC detail/alerts/proof before
// it leaves the server (never fake-blurred client-side). Free keeps
// the full device list, attention-count teases, scan, export, delete.
// Pilot/paid get everything. See plan.mjs for the launch flip.
// Owner name/type overrides (device-overrides.mjs): display/grouping
// only. Finding honesty merge: the detected analysis is the floor —
// an owner type resolves only the "unknown device" finding (the
// owner identified it) and can ADD type-specific seed findings for
// the type they claim; it never removes a red (or any other)
// finding the scan produced. Firmware verdicts assess the scanned
// device as reported, never the relabel.
function withOwnerOverrides(rec, detected) {
  const overridden = applyDeviceOverrides(detected, rec.deviceOverrides);
  return overridden.map((d, i) => {
    if (!d.owner_type) return d;
    const retyped = analyzeDevices([d])[0];
    const findings = (detected[i].findings || []).filter((f) =>
      !(f.code === "unknown-device" && d.owner_type !== "Unknown"));
    for (const f of retyped.findings || []) {
      if (f.code.startsWith("seed-") &&
          !findings.some((x) => x.code === f.code)) findings.push(f);
    }
    const status = findings.some((f) => f.severity === "red") ? "red"
      : findings.some((f) => f.severity === "orange") ? "orange" : "green";
    return { ...d, findings, status };
  });
}
// Match a dashboard device reference (MAC first, then any name the
// owner sees, including their own rename) back to the SCANNED
// device. Callers assess/confirm the scanned facts, never the label.
function findScannedDevice(rec, wantMac, wantName, { macStrict = false } = {}) {
  const rawDevices = Array.isArray(rec.devices) ? rec.devices : [];
  const analyzed = analyzeDevices(rawDevices);
  const at = (idx) => idx >= 0
    ? { device: analyzed[idx], raw: rawDevices[idx], ambiguous: false }
    : { device: null, raw: null, ambiguous: false };
  if (wantMac) {
    const idx = analyzed.findIndex((d) =>
      String(d.mac || "").toLowerCase() === wantMac);
    // Labeling (device-override) is MAC-strict: never label a
    // different device because a stale MAC missed. Firmware/confirm
    // keep their historical name fallback (randomized MACs move).
    if (idx >= 0 || macStrict) return at(idx);
  }
  if (!wantName) return at(-1);
  const overridden = applyDeviceOverrides(analyzed, rec.deviceOverrides);
  const matches = analyzed.map((d, i) => i).filter((i) =>
    [analyzed[i].name, analyzed[i].friendly_name, analyzed[i].hostname,
      overridden[i].owner_name].includes(wantName));
  if (matches.length > 1) return { device: null, raw: null, ambiguous: true };
  return at(matches.length ? matches[0] : -1);
}
const pub = (rec) => {
  const raw = publicRecord(rec, analyzeDevices, summarize);
  const detected = mergePcIdentity(raw.devices, sentinelLatest(rec));
  const devices = applyConfirmations(
    withOwnerOverrides(rec, detected), rec.manualConfirmations);
  const base = { ...raw, devices, sentry: summarize(devices) };
  const latest = sentinelLatest(rec);
  const history = sentinelHistory(rec);
  const scamAlerts = scamGuardAlerts(history, rec.scamAlertAcks);
  const census = pcCensus(history, devices);
  const pcConf = rec.pcConfirmations?.["DK-WIN-UPDATE"];
  const pcState = latest ? pcConfirmationState(pcConf, latest) : { active: false };
  const plan = planOf(rec);
  const full = {
    ...base,
    plan,
    features: { paid: plan !== "free" },
    attention: attentionCounts(devices, latest, rec.changeEvents, {
      scamAlerts: scamAlerts.length,
      censusFlagged: census.filter((c) =>
        c.verdict === "email-only" || c.verdict === "retire").length,
    }),
    scamAlerts,
    // Owner's own labels: free and Knight alike (own data, exported).
    deviceOverrides: cleanOverrides(rec.deviceOverrides),
    pcCensus: census,
    backupCheck: backupAssessment(latest?.deep?.backup),
    tuneupCheck: tuneupAssessment(latest?.deep?.tuneup),
    tuneupFixQueue: cleanTuneupQueue(rec),
    tuneupFixLog: cleanTuneupLog(rec).slice(-10),
    sentinelLatest: latest ? { ...latest,
      pcConfirmation: pcState.active ? { at: pcConf.at, source: "owner" } : null } : latest,
    sentinelReportCount: sentinelHistory(rec).length,
    changeEvents: (Array.isArray(rec.changeEvents) ? rec.changeEvents : []).slice(-100),
    proof: proofReport(rec, base.devices),
    emailAlerts: smtpConfigured(),
    defenderScanQueued: Boolean(rec.defenderScanQueuedAt),
    firewallFixQueue: cleanFwQueue(rec),
    firewallFixLog: cleanFwLog(rec).slice(-10),
  };
  if (plan !== "free") return full;
  return {
    ...full,
    devices: devices.map(stripDeviceForFree),
    sentry: { total: devices.length, needingAttention: full.attention.needingAttention },
    sentinelLatest: null,
    sentinelReportCount: 0,
    changeEvents: [],
    proof: null,
    updateRequests: [],
    defenderScanQueued: false,
    firewallFixQueue: [],
    firewallFixLog: [],
    scamAlerts: [],
    pcCensus: [],
    backupCheck: null,
    tuneupCheck: null,
    tuneupFixQueue: [],
    tuneupFixLog: [],
    upgrade: UPGRADE_COPY,
  };
};
const planRequired = () => json(
  { error: "Knight plan required", plan: "free", upgrade: UPGRADE_COPY }, 403);
const downloadName = (uploadToken) => `DeviceKnight-${uploadToken}.exe`;

// Shared PC-check store: duplicate scanId + identical summary is
// idempotent, same scanId + changed summary is a 409 conflict, append
// merges onto the latest record (preserves concurrent inventory
// upload), history capped at 20.
async function storeSentinelSummary(store, homeCode, rec, summary) {
  const latest = (await store.get(homeCode, { type: "json" })) || rec;
  const history = sentinelHistory(latest);
  const existing = history.find((r) => r.scanId === summary.scanId);
  if (existing) {
    const { receivedAt, ...existingSummary } = existing;
    if (JSON.stringify(existingSummary) === JSON.stringify(summary)) {
      return { status: 200, body: { ok: true, duplicate: true, report: existing } };
    }
    return { status: 409, body: { error: "sentinel scan id already recorded with different results" } };
  }
  const stored = { ...summary, receivedAt: new Date().toISOString() };
  const merged = await writeHomeMerged(store, homeCode, rec, (fresh) => {
    const freshHistory = sentinelHistory(fresh);
    const raced = freshHistory.find((r) => r.scanId === summary.scanId);
    if (raced) {
      fresh.sentinelReports = freshHistory;
      return { duplicate: true, report: raced, count: freshHistory.length };
    }
    fresh.sentinelReports = [...freshHistory, stored].slice(-SENTINEL_HISTORY_CAP);
    return { duplicate: false, report: stored, count: fresh.sentinelReports.length };
  });
  return { status: merged.duplicate ? 200 : 201, body: { ok: true, ...merged } };
}

// Merge-on-write for home-record mutations: re-read the latest stored
// record and apply only this operation's change, so a mutation based
// on a stale snapshot cannot erase a concurrent inventory upload or
// Sentinel report (Round 3 data-loss defect). Residual: no
// transactions in the blob store, so the re-read→write window can
// still race — far narrower than writing the request-start snapshot.
async function writeHomeMerged(store, code, rec, apply) {
  const latest = (await store.get(code, { type: "json" })) || rec;
  const result = apply(latest);
  await store.setJSON(code, latest);
  if (rec && rec !== latest) Object.assign(rec, latest);
  return result;
}

// DK-205: attempt-marker rate limit (best-effort atomic on a
// transaction-less store, same pattern as DK-203). Each attempt writes its
// own marker in the current window bucket, waits briefly for concurrent
// markers to land, then ranks all markers by a time-ordered sort key:
// only the first `max` attempts in the window proceed, so a parallel
// burst cannot read-modify-write its way past the cap. Markers from older
// buckets are pruned opportunistically. Residual: listing is O(store)
// and cross-instance ordering is approximate — replace with a
// transactional quota store before scale.
let rlCounter = 0;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function rateLimit(store, key, max, windowMs = 3600000, settleMs = 25) {
  const now = Date.now();
  const bucket = Math.floor(now / windowMs);
  const prefix = `rl:${hashToken(key)}:`;
  const sortKey = `${String(now).padStart(15, "0")}-${String(++rlCounter).padStart(8, "0")}-${hashToken(String(now) + rlCounter + Math.random()).slice(0, 8)}`;
  const myKey = `${prefix}${bucket}:${sortKey}`;
  await store.setJSON(myKey, { at: new Date(now).toISOString(), bucket });
  if (settleMs > 0) await sleep(settleMs);
  if (!store.list) return; // marker written; cannot rank without listing
  const listed = await store.list();
  const blobs = Array.isArray(listed) ? listed : (listed?.blobs || []);
  const mine = [];
  for (const b of blobs) {
    const k = b?.key;
    if (!k || !k.startsWith(prefix)) continue;
    const rest = k.slice(prefix.length);
    const bkt = Number(rest.split(":")[0]);
    if (bkt === bucket) mine.push(rest.slice(String(bucket).length + 1));
    else if (Number.isFinite(bkt) && bkt < bucket && store.delete) {
      try { await store.delete(k); } catch { /* prune is best-effort */ }
    }
  }
  if (!mine.includes(sortKey)) mine.push(sortKey);
  mine.sort();
  if (mine.indexOf(sortKey) >= max) throw new BadInput("too many requests", 429);
}


// Pilot gate (owner direction, Dec 24): DeviceKnight is pilot-only — free scan and
// Founding 50 until launch. Registration must enforce that, not just the
// banner. Cap defaults to 50 homes (FOUNDING_CAP overrides for tests /
// operator control). Best-effort on the transaction-less store, same
// claim-marker pattern as DK-203/DK-205: write a claim, settle, rank it
// against existing homes + concurrent claims; over-cap claims are removed
// and refused with no session, no download, and no stored waitlist data.
let foundingCounter = 0;
async function claimFoundingSlot(store, env) {
  const parsed = Number.parseInt(env.FOUNDING_CAP ?? "50", 10);
  const cap = Number.isFinite(parsed) && parsed >= 0 ? parsed : 50;
  if (!store.list) return { ok: true, release: async () => {} };
  const now = Date.now();
  const sortKey = `${String(now).padStart(15, "0")}-${String(++foundingCounter).padStart(8, "0")}-${hashToken(String(now) + foundingCounter + Math.random()).slice(0, 8)}`;
  const myKey = `founding-claim:${sortKey}`;
  await store.setJSON(myKey, { at: new Date(now).toISOString() });
  await sleep(25);
  const listed = await store.list();
  const blobs = Array.isArray(listed) ? listed : (listed?.blobs || []);
  let homes = 0; const claims = [];
  for (const b of blobs) {
    const k = b?.key; if (!k) continue;
    if (/^DK-/i.test(k)) homes++;
    else if (k.startsWith("founding-claim:")) claims.push(k.slice("founding-claim:".length));
  }
  if (!claims.includes(sortKey)) claims.push(sortKey);
  claims.sort();
  const release = async () => { try { await store.delete(myKey); } catch { /* best-effort */ } };
  if (homes + claims.indexOf(sortKey) >= cap) { await release(); return { ok: false, release }; }
  return { ok: true, release };
}

function clientIp(req) {
  // Rate-limit identity must come from the platform, never the client:
  // x-forwarded-for is client-supplied on the first hop, so rotating
  // it would mint a fresh rate-limit bucket per request. Netlify sets
  // x-nf-client-connection-ip to the real connection IP; trust only
  // that (and only when it parses as an IP). Without it, everyone
  // shares the "unknown" bucket — fail closed, never bypassable.
  const direct = (req.headers.get("x-nf-client-connection-ip") || "").trim();
  return isValidIp(direct) ? direct : "unknown";
}

export function createHandler(store, env = process.env) {
  return async (req) => {
    try {
      const ip = clientIp(req);

      if (req.method === "GET") {
        const token = cookieToken(req);
        const sessionCode = token ? await sessionHome(store, token) : null;
        if (!sessionCode) return fail(401, "unauthorized");
        const rec = await store.get(sessionCode, { type: "json" });
        if (!rec) return fail(401, "unauthorized");
        if (rec.verificationRequired && !rec.verified) return fail(403, "email verification required");
        // Sentry v1: latest Sentinel summary for the session's own home.
        let queryAction = null;
        try { queryAction = new URL(req.url).searchParams.get("action"); } catch { /* ignore */ }
        if (queryAction === "sentinel-latest") {
          if (!hasPaidFeatures(rec)) return planRequired();
          return json({ ok: true, report: sentinelLatest(rec), count: sentinelHistory(rec).length });
        }
        // DK-207: refresh returns the existing pairing, never rotates it.
        // This read must not rewrite the home record (Round 3): with an
        // existing pairing ensureUploadToken writes nothing, so a poll
        // racing a scanner upload cannot erase the new inventory. Only
        // a home with no pairing yet gets one created (merged write).
        const uploadToken = await ensureUploadToken(store, rec);
        return json({ ...pub(rec), downloadName: downloadName(uploadToken) });
      }
      if (req.method !== "POST") return json({ error: "method not allowed" }, 405, { allow: "GET, POST" });

      // Strict media-type essence, never a substring match: a
      // CORS-safelisted "text/plain; application/json" simple request
      // must not reach register/login (login CSRF, QA Dec 31 pass 5).
      // Parameters (charset) are fine; every real client (app.html,
      // scanner) sends exactly application/json.
      const mediaType = (req.headers.get("content-type") || "")
        .split(";")[0].trim().toLowerCase();
      if (mediaType !== "application/json") return fail(415, "unsupported media type");
      // Defense in depth: a browser POST whose Origin host differs
      // from the target Host is cross-site and never mutates. Absent
      // Origin (scanner, non-browser clients) is allowed — the strict
      // media type + CSRF header already force a preflight cross-site.
      const origin = req.headers.get("origin");
      if (origin) {
        let originHost = null;
        try { originHost = new URL(origin).host; } catch { /* "null", garbage */ }
        if (!originHost || originHost !== new URL(req.url).host) {
          return fail(403, "forbidden");
        }
      }
      const text = await req.text();
      if (new TextEncoder().encode(text).length > LIMITS.bodyBytes) return fail(413, "request too large");
      let body;
      try { body = JSON.parse(text); } catch { return fail(400, "invalid request"); }
      if (!body || typeof body !== "object" || Array.isArray(body)) return fail(400, "invalid request");

      const action = body.action;

      if (action === "register") {
        await rateLimit(store, `register:${ip}`, 10);
        const { email, home, password } = validateRegister(body);
        const pwProblem = passwordProblem(password);
        if (pwProblem) throw new BadInput(pwProblem);
        // DK-202: when mail is configured, signup is PENDING until the
        // emailed magic link is redeemed — no session, no scanner
        // credential, no upload before ownership is verified. Duplicate
        // emails get the same generic pending response (a sign-in link is
        // sent to the existing home) so registration cannot enumerate or
        // create ambiguous duplicate logins.
        // When SMTP is NOT configured (current pilot state), there is no
        // way to deliver a verification link, so registration proceeds
        // immediately but is flagged verified:false /
        // verificationRequired:false. That is a documented residual risk:
        // the moment ZOHO_SMTP_USER/PASS are set, new signups require
        // verification, and any home still flagged unverified should be
        // verified via magic link before it is trusted.
        const requireVerification = smtpConfigured(env);
        // Duplicate email (any mode): never create a second, ambiguous
        // home for the same login email, and never reveal that the
        // email is registered. Same generic pending response as a new
        // signup; when mail works, the existing owner gets a sign-in
        // link (which is also the forgot-password path).
        const existing = await findHomesByEmail(store, email);
        if (existing.length) {
          if (requireVerification) {
            await requestLogin(store, email, env);
            return json({ ok: true, pendingVerification: true }, 201);
          }
          // SMTP off (pilot): no email can be sent, so never claim one
          // is coming. Generic wording confirms nothing about whether
          // the email is registered; recovery is via support.
          return json({ ok: true, pendingVerification: false, duplicateHint: true,
            message: "If this email already has a DeviceKnight account, sign in with your password. Forgot it? During the pilot we cannot send reset emails — email support@deviceknight.com from this address and we will help you recover it, usually within one business day." }, 201);
        }
        // Pilot default: Founding cap applies. Once DEFAULT_PLAN=free
        // (launch), registration is open and accounts start free.
        const newPlan = defaultPlan(env);
        const slot = newPlan === "pilot"
          ? await claimFoundingSlot(store, env)
          : { ok: true, release: async () => {} };
        if (!slot.ok) return json({ ok: false, pilotFull: true, error: "pilot full" }, 403);
        let code = null;
        for (let attempt = 0; attempt < 10 && !code; attempt++) {
          const candidate = newHouseholdCode();
          if (!(await store.get(candidate, { type: "json" }))) code = candidate;
        }
        if (!code) throw new Error("could not allocate household code");
        const rec = {
          code, email, home, plan: newPlan, created: new Date().toISOString(),
          devices: [], scanRequested: true, updateRequests: [],
          verified: false, verificationRequired: requireVerification,
          ...(await hashPassword(password)),
        };
        await store.setJSON(code, rec);
        await slot.release();
        if (requireVerification) {
          await requestLogin(store, email, env, undefined, code);
          return json({ ok: true, pendingVerification: true }, 201);
        }
        const uploadToken = await issueUploadToken(store, rec);
        const sessionToken = await createSession(store, code);
        return json({ ...pub(rec), downloadName: downloadName(uploadToken) }, 201,
          { "set-cookie": sessionCookie(sessionToken) });
      }

      if (action === "login") {
        // Email + password sign-in (primary path). Generic failure for
        // unknown email, no-password home, and wrong password alike —
        // no account enumeration. Magic link below stays as the
        // forgot-password fallback.
        await rateLimit(store, `login:${ip}`, 20);
        const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
        await rateLimit(store, `login-email:${hashToken(email)}`, 10);
        const password = typeof body.password === "string" ? body.password : "";
        const homes = validEmail(email) ? await findHomesByEmail(store, email) : [];
        let rec = null;
        for (const home of homes) {
          if (await verifyPassword(password, home)) { rec = home; break; }
        }
        if (!rec) {
          if (!homes.length) await verifyPassword(password, null); // timing parity
          return fail(401, "email or password incorrect");
        }
        if (rec.verificationRequired && !rec.verified) {
          return fail(403, "email verification required");
        }
        const uploadToken = await ensureUploadToken(store, rec);
        const sessionToken = await createSession(store, rec.code);
        return json({ ...pub(rec), downloadName: downloadName(uploadToken) }, 200,
          { "set-cookie": sessionCookie(sessionToken) });
      }

      if (action === "login-request") {
        await rateLimit(store, `login-request:${ip}`, 10);
        const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
        if (!validEmail(email)) return json({ ok: true, emailSent: false });
        if (!smtpConfigured(env)) {
          // Pilot honesty: no sign-in/reset email can be sent yet.
          // Generic response (no enumeration) with the real recovery path.
          return json({ ok: true, emailSent: false,
            message: "During the pilot DeviceKnight cannot send sign-in or password-reset emails, so no email is on its way. Sign in with your password, or email support@deviceknight.com from your registered address for account recovery, usually within one business day." });
        }
        await requestLogin(store, email, env);
        return json({ ok: true, emailSent: true });
      }

      if (action === "login-verify") {
        await rateLimit(store, `login-verify:${ip}`, 20);
        const homeCode = await verifyLoginToken(store, cleanStr(body.token, 200));
        if (!homeCode) return fail(401, "unauthorized");
        const rec = await store.get(homeCode, { type: "json" });
        if (!rec) return fail(401, "unauthorized");
        // DK-202: redeeming the emailed link proves mailbox ownership.
        // DK-207: sign-in must not rotate the enrolled scanner credential.
        // Verified fields are merged onto the latest record (not written
        // via this possibly-stale snapshot) inside ensureUploadToken.
        const uploadToken = await ensureUploadToken(store, rec,
          { verified: true, verifiedAt: new Date().toISOString() });
        const sessionToken = await createSession(store, homeCode);
        return json({ ...pub(rec), downloadName: downloadName(uploadToken) }, 200,
          { "set-cookie": sessionCookie(sessionToken) });
      }

      if (action === "legacy-claim") {
        // DK-201: disabled unless the operator explicitly enables a
        // controlled migration window with LEGACY_CLAIM=on.
        if (env.LEGACY_CLAIM !== "on") return fail(401, "unauthorized");
        await rateLimit(store, `legacy-claim:${ip}`, 10);
        const code = cleanStr(body.code, 40);
        if (!code || !/^DK-/i.test(code)) return fail(401, "unauthorized");
        const rec = await store.get(code, { type: "json" });
        if (!rec) return fail(401, "unauthorized");
        const uploadToken = await ensureUploadToken(store, rec);
        const sessionToken = await createSession(store, code);
        return json({ ...pub(rec), downloadName: downloadName(uploadToken) }, 200,
          { "set-cookie": sessionCookie(sessionToken) });
      }

      if (action === "upload") {
        const presented = cleanStr(body.token || body.code, 100);
        await rateLimit(store, `upload:${hashToken(presented || "")}`, 60);
        const homeCode = presented ? await homeForUploadToken(store, presented) : null;
        let rec = homeCode ? await store.get(homeCode, { type: "json" }) : null;
        // DK-201: household-code upload fallback is disabled by default;
        // only an explicit LEGACY_CLAIM=on migration window re-enables it,
        // and only for homes that have no scoped upload token yet.
        if (!rec && presented && env.LEGACY_CLAIM === "on") {
          const candidate = await store.get(presented, { type: "json" });
          if (candidate && !candidate.uploadTokenHash) rec = candidate;
        }
        if (!rec) return fail(401, "unauthorized");
        // DK-202: a pending (unverified) home cannot store inventory.
        if (rec.verificationRequired && !rec.verified) return fail(403, "email verification required");
        const devices = validateInventory(body.inventory);
        // Resident-agent change detection: diff vs previous inventory
        // inside the merged write so the baseline is the latest stored
        // devices. First-ever scan is baseline — no new-device alerts.
        let freshEvents = [];
        const count = await writeHomeMerged(store, rec.code || homeCode || presented, rec, (latest) => {
          const baseline = !Array.isArray(latest.scanHistory) || latest.scanHistory.length === 0;
          // Persisted per-home known-identity history (30d window) so a
          // device that flaps away and back is not re-alerted as new.
          freshEvents = diffDevices(latest.devices || [], devices, { baseline,
            knownIdentities: latest.knownIdentities,
            scope: latest.code || homeCode || presented });
          latest.knownIdentities = mergeKnownIdentities(latest.knownIdentities, devices);
          latest.changeEvents = appendEvents(latest.changeEvents, freshEvents);
          const analyzed = analyzeDevices(devices);
          const needing = analyzed.filter((d) => d.status === "orange" || d.status === "red").length;
          latest.scanHistory = [...(Array.isArray(latest.scanHistory) ? latest.scanHistory : []),
            { at: new Date().toISOString(), count: devices.length, needingAttention: needing }]
            .slice(-SCAN_HISTORY_CAP);
          latest.devices = devices;
          latest.updated = new Date().toISOString();
          latest.scanRequested = false;
          return devices.length;
        });
        // New-device email alert only when SMTP is configured; until
        // then alerts are dashboard-only (documented, never faked).
        const newOnes = freshEvents.filter((e) => e.type === "new-device");
        if (newOnes.length && hasPaidFeatures(rec) && smtpConfigured(env) && rec.email) {
          try {
            await sendMail({
              user: env.ZOHO_SMTP_USER, pass: env.ZOHO_SMTP_PASS,
              host: env.ZOHO_SMTP_HOST || "smtp.zoho.com",
              port: Number(env.ZOHO_SMTP_PORT || 465),
              to: rec.email,
              subject: "DeviceKnight: new device on your home network",
              text: "A new device joined your home network: " +
                newOnes.map((e) => e.name).join(", ") +
                ".\n\nOpen your dashboard to confirm you recognize it:\nhttps://deviceknight.com/app.html\n\nIf you don't recognize it, change your Wi-Fi password and remove it.",
            });
          } catch { /* dashboard alert still stands */ }
        }
        return json({ ok: true, count, changes: freshEvents.length });
      }

      if (action === "scanner-tasks") {
        // Token-scoped: scanner asks whether a Defender quick scan was
        // queued from the dashboard. One boolean, own home only.
        const presented = cleanStr(body.token || body.code, 100);
        await rateLimit(store, `scanner-tasks:${hashToken(presented || "")}`, 60);
        const homeCode = presented ? await homeForUploadToken(store, presented) : null;
        const rec = homeCode ? await store.get(homeCode, { type: "json" }) : null;
        if (!rec) return fail(401, "unauthorized");
        // Undo entries are delivered even on a lapsed/free plan: the
        // owner can always take a fix back (QA Dec 31 pass 4 — undo
        // queued but never delivered, so it silently never applied).
        // New (non-undo) fixes and Defender scans stay paid.
        const queue = cleanFwQueue(rec);
        const tuneupQueue = cleanTuneupQueue(rec);
        return json({ ok: true,
          defenderScan: hasPaidFeatures(rec) && Boolean(rec.defenderScanQueuedAt),
          firewallFixes: hasPaidFeatures(rec) ? queue
            : queue.filter((e) => typeof e.undoOf === "string"),
          tuneupFixes: hasPaidFeatures(rec) ? tuneupQueue
            : tuneupQueue.filter((e) => typeof e.undoOf === "string") });
      }

      if (action === "sentinel-upload") {
        // Automatic PC check from the scanner shortcut. Pairing/upload
        // token auth (write-only, own home only — see scope note at
        // top). No session/CSRF: the scanner is not a browser. Strict
        // fields + strict summary validator; nothing else is stored.
        const presented = cleanStr(body.token || body.code, 100);
        await rateLimit(store, `sentinel-upload:${hashToken(presented || "")}`, 60);
        const extra = Object.keys(body).filter((k) => !["action", "token", "code", "report"].includes(k));
        if (extra.length || !body.report) return fail(400, "invalid sentinel report");
        if (new TextEncoder().encode(JSON.stringify(body.report)).length > SENTINEL_REPORT_MAX_BYTES) {
          return fail(413, "sentinel report too large");
        }
        const homeCode = presented ? await homeForUploadToken(store, presented) : null;
        const rec = homeCode ? await store.get(homeCode, { type: "json" }) : null;
        if (!rec) return fail(401, "unauthorized");
        if (rec.verificationRequired && !rec.verified) return fail(403, "email verification required");
        // PC scanning is a paid (Knight) feature — same gate as the
        // session sentinel-report path, enforced server-side here too.
        // One exception (QA Dec 31 pass 4): a lapsed/free plan may
        // report back the result of a queued firewall UNDO, so the
        // take-back actually retires instead of re-applying every
        // scan. Only results matching a queued undo entry are
        // processed; the PC report itself is NOT stored for free.
        let summary;
        try { summary = normalizeSentinelReport(body.report); }
        catch (err) {
          if (!hasPaidFeatures(rec)) return planRequired();
          throw err;
        }
        const allFixes = summary.schemaVersion >= 4 ? (summary.deep?.firewall?.fixes || []) : [];
        const allTuneupFixes = summary.schemaVersion >= 5 ? (summary.deep?.tuneup?.fixes || []) : [];
        if (!hasPaidFeatures(rec)) {
          const undoIds = new Set(cleanFwQueue(rec)
            .filter((e) => typeof e.undoOf === "string").map((e) => e.id));
          const undoFixes = allFixes.filter((f) => undoIds.has(f.id));
          const tuneupUndoIds = new Set(cleanTuneupQueue(rec)
            .filter((e) => typeof e.undoOf === "string").map((e) => e.id));
          const tuneupUndoFixes = allTuneupFixes.filter((f) => tuneupUndoIds.has(f.id));
          if (!undoFixes.length && !tuneupUndoFixes.length) {
            const alreadyLogged = allFixes.some((f) => cleanFwLog(rec)
              .some((e) => e.id === f.id && typeof e.undoOf === "string")) ||
              allTuneupFixes.some((f) => cleanTuneupLog(rec)
              .some((e) => e.id === f.id && typeof e.undoOf === "string"));
            if (alreadyLogged) return json({ ok: true, duplicate: true });
            return planRequired();
          }
          await writeHomeMerged(store, homeCode, rec, (latest) => {
            let queue = cleanFwQueue(latest);
            const log = cleanFwLog(latest);
            const at = new Date().toISOString();
            for (const fix of undoFixes) {
              const matched = queue.find((e) => e.id === fix.id &&
                typeof e.undoOf === "string");
              if (!matched) continue;
              if (fix.result !== "needs-admin") {
                queue = queue.filter((e) => e !== matched);
              }
              log.push({ id: fix.id, action: fix.action, target: fix.target,
                result: fix.result, prev: fix.prev, at, undoOf: matched.undoOf });
            }
            latest.firewallFixQueue = queue.slice(-FW_QUEUE_CAP);
            latest.firewallFixLog = log.slice(-FW_LOG_CAP);
            let tQueue = cleanTuneupQueue(latest);
            const tLog = cleanTuneupLog(latest);
            for (const fix of tuneupUndoFixes) {
              const matched = tQueue.find((e) => e.id === fix.id &&
                typeof e.undoOf === "string");
              if (!matched) continue;
              if (fix.result !== "needs-admin") {
                tQueue = tQueue.filter((e) => e !== matched);
              }
              tLog.push({ id: fix.id, action: fix.action, target: fix.target,
                result: fix.result, prev: fix.prev, at, undoOf: matched.undoOf });
            }
            latest.tuneupFixQueue = tQueue.slice(-FW_QUEUE_CAP);
            latest.tuneupFixLog = tLog.slice(-FW_LOG_CAP);
          });
          return json({ ok: true,
            undoResultsRecorded: undoFixes.length + tuneupUndoFixes.length });
        }
        const result = await storeSentinelSummary(store, homeCode, rec, summary);
        const fwFixes = allFixes;
        // A duplicate re-upload must not re-log fix results.
        const processFixes = (fwFixes.length || allTuneupFixes.length) &&
          !result.body.duplicate;
        if ((summary.deep?.defenderScan?.ran && rec.defenderScanQueuedAt) || processFixes) {
          await writeHomeMerged(store, homeCode, rec, (latest) => {
            if (summary.deep?.defenderScan?.ran && latest.defenderScanQueuedAt) {
              latest.defenderScanQueuedAt = null;
              latest.defenderScanLog = [...(Array.isArray(latest.defenderScanLog) ? latest.defenderScanLog : []),
                { at: new Date().toISOString(), result: summary.deep.defenderScan.result }].slice(-50);
            }
            if (processFixes) {
              let queue = cleanFwQueue(latest);
              const log = cleanFwLog(latest);
              const at = new Date().toISOString();
              for (const fix of fwFixes) {
                const idx = queue.findIndex((e) => e.id === fix.id);
                const matched = idx >= 0 ? queue[idx]
                  : queue.find((e) => e.action === fix.action && e.target === fix.target);
                // needs-admin stays queued for the next scan; every
                // other result retires the queue entry.
                if (fix.result !== "needs-admin" && matched) {
                  queue = queue.filter((e) => e !== matched);
                }
                log.push({ id: fix.id, action: fix.action, target: fix.target,
                  result: fix.result, prev: fix.prev, at,
                  ...(matched?.undoOf ? { undoOf: matched.undoOf } : {}) });
              }
              latest.firewallFixQueue = queue.slice(-FW_QUEUE_CAP);
              latest.firewallFixLog = log.slice(-FW_LOG_CAP);
              let tQueue = cleanTuneupQueue(latest);
              const tLog = cleanTuneupLog(latest);
              for (const fix of allTuneupFixes) {
                const idx = tQueue.findIndex((e) => e.id === fix.id);
                const matched = idx >= 0 ? tQueue[idx]
                  : tQueue.find((e) => e.action === fix.action && e.target === fix.target);
                if (fix.result !== "needs-admin" && matched) {
                  tQueue = tQueue.filter((e) => e !== matched);
                }
                tLog.push({ id: fix.id, action: fix.action, target: fix.target,
                  result: fix.result, prev: fix.prev, at: new Date().toISOString(),
                  ...(matched?.undoOf ? { undoOf: matched.undoOf } : {}) });
              }
              latest.tuneupFixQueue = tQueue.slice(-FW_QUEUE_CAP);
              latest.tuneupFixLog = tLog.slice(-FW_LOG_CAP);
            }
          });
        }
        return json(result.body, result.status);
      }

      // Session mutations: session cookie only, CSRF header required, and the
      // record is loaded by sessionCode alone so cross-tenant access is impossible.
      const token = cookieToken(req);
      const sessionCode = token ? await sessionHome(store, token) : null;
      if (!sessionCode) return fail(401, "unauthorized");
      if ((req.headers.get("x-deviceknight") || "").trim() !== "1") return fail(403, "forbidden");
      const rec = await store.get(sessionCode, { type: "json" });
      if (!rec && action !== "logout" && action !== "delete") return fail(401, "unauthorized");
      if (rec && rec.verificationRequired && !rec.verified &&
          action !== "logout" && action !== "delete") {
        return fail(403, "email verification required");
      }

      if (action === "sentinel-report") {
        if (!hasPaidFeatures(rec)) return planRequired();
        // Legacy session-bound + CSRF paste path (compat only; the
        // customer UI no longer offers it). Accepts both the cloud
        // summary (Report.schema.json) and the Sentinel CLI's local
        // report format; the CLI adapter strips evidence/advice strings
        // and stores summary only. Either way the strict validator
        // rejects extra fields and any claim that
        // keylogger/tracking/malware were assessed.
        await rateLimit(store, `sentinel-report:${sessionCode}`, 60);
        const extra = Object.keys(body).filter((k) => k !== "action" && k !== "report");
        if (extra.length || !body.report) return fail(400, "invalid sentinel report");
        if (new TextEncoder().encode(JSON.stringify(body.report)).length > SENTINEL_REPORT_MAX_BYTES) {
          return fail(413, "sentinel report too large");
        }
        const summary = normalizeSentinelReport(body.report);
        const result = await storeSentinelSummary(store, sessionCode, rec, summary);
        return json(result.body, result.status);
      }
      if (action === "set-password") {
        // Existing homes created before passwords existed set one here
        // (session-authenticated). Changing an existing password also
        // requires the current one.
        await rateLimit(store, `set-password:${sessionCode}`, 10);
        const pwProblem = passwordProblem(body.password);
        if (pwProblem) throw new BadInput(pwProblem);
        if (hasPassword(rec) &&
            !(await verifyPassword(typeof body.currentPassword === "string" ? body.currentPassword : "", rec))) {
          return fail(401, "email or password incorrect");
        }
        const fields = await hashPassword(body.password);
        await writeHomeMerged(store, sessionCode, rec, (latest) => Object.assign(latest, fields));
        return json({ ok: true, hasPassword: true });
      }
      if (action === "download-token") {
        // Downloads paused until the scanner is signed and independently
        // tested. Refuse to issue a personal download name; registration,
        // sign-in, dashboard, export and delete remain available. Existing
        // pairing is preserved server-side for the signed release.
        return json({ error: "downloads_paused",
          message: "Downloads are paused until the scanner is signed and independently tested." }, 503);
      }
      if (action === "scan") {
        await writeHomeMerged(store, sessionCode, rec, (latest) => { latest.scanRequested = true; });
        return json(pub(rec));
      }
      if (action === "update-request") {
        if (!hasPaidFeatures(rec)) return planRequired();
        const raw = cleanStr(body.device, 120);
        // MAC identifies the exact device: the UI sends a friendly name
        // ("Ring device") shared by several devices and absent from the
        // scanned names, so name-only matching both queued guidance for
        // owner-confirmed devices and collapsed distinct devices (QA
        // Dec 30 pass 3). Name-only stays permissive for no-MAC devices.
        const wantMac = (cleanStr(body.mac, 40) || "").toLowerCase();
        const analyzed = applyConfirmations(
          analyzeDevices(Array.isArray(rec.devices) ? rec.devices : []), rec.manualConfirmations);
        const byMac = wantMac
          ? analyzed.find((d) => String(d.mac || "").toLowerCase() === wantMac) || null
          : null;
        if (wantMac && !byMac) return fail(404, "device not found in your last scan");
        const confirmedNames = new Set(applyDeviceOverrides(analyzed, rec.deviceOverrides)
          .filter((d) => d.manualConfirmation)
          .flatMap((d) => [d.name, d.friendly_name, d.hostname, d.owner_name].filter(Boolean)));
        if ((byMac && byMac.manualConfirmation) || (raw && confirmedNames.has(raw))) {
          return json({ ok: true, excluded: "owner-confirmed" });
        }
        const request = {
          device: raw && raw.trim() ? raw : "Device",
          ...(wantMac ? { mac: wantMac } : {}),
          requested: new Date().toISOString(),
          status: "queued",
        };
        // Repeat clicks / poll-rebuilt buttons / guidance-for-all after a
        // reload must not pile up duplicates (or inflate the proof count):
        // same device queued within 7 days dedupes; older may re-request.
        const dedupeKey = wantMac || request.device.toLowerCase();
        const cutoff = Date.now() - 7 * 24 * 60 * 60 * 1000;
        let deduped = null;
        await writeHomeMerged(store, sessionCode, rec, (latest) => {
          const list = Array.isArray(latest.updateRequests) ? latest.updateRequests : [];
          deduped = list.find((r) => r && r.status === "queued" &&
            String(r.mac || r.device || "").toLowerCase() === dedupeKey &&
            Date.parse(r.requested) >= cutoff) || null;
          latest.updateRequests = deduped ? list : [...list, request].slice(-50);
        });
        return json({ ok: true, request: deduped || request, ...(deduped ? { deduped: true } : {}) });
      }
      if (action === "firmware-check") {
        if (!hasPaidFeatures(rec)) return planRequired();
        // Click-into-device firmware check. The device is matched
        // against this home's own scanned inventory (by MAC first,
        // then name) so the verdict uses scanned facts, not whatever
        // the browser claims. Result is curated/honest (firmware.mjs);
        // unknown verdicts queue guidance. Deduped per device+reported
        // version so repeat clicks don't pile up records.
        await rateLimit(store, `firmware-check:${sessionCode}`, 60);
        const wantMac = (cleanStr(body.mac, 40) || "").toLowerCase();
        const wantName = cleanStr(body.device, 120) || "";
        // Owner rename may be how the UI names it; the verdict still
        // assesses the scanned record exactly as reported.
        const found = findScannedDevice(rec, wantMac, wantName);
        if (found.ambiguous) return fail(409, "more than one device has that name — open the exact device and try again");
        const device = found.raw;
        if (!device) return fail(404, "device not found in your last scan");
        let result = assessFirmware(device);
        const confirmed = applyConfirmations(analyzeDevices([device]), rec.manualConfirmations)[0];
        if (confirmed.manualConfirmation) {
          const redFindings = (confirmed.findings || [])
            .filter((f) => f.severity === "red");
          const checkedOn = new Date(confirmed.manualConfirmation.at).toLocaleDateString();
          if (redFindings.length) {
            // A firmware confirmation never clears red risk, and the
            // headline must not read as an all-clear on a red device.
            const risks = redFindings
              .map((f) => String(f.reason || f.code || "red risk").slice(0, 160))
              .join(" ");
            result = { ...result, verdict: "owner-confirmed", status: "red",
              headline: "You confirmed the firmware — a red risk still needs attention",
              detail: "You checked this device yourself on " + checkedOn +
                " and confirmed its firmware is up to date. DeviceKnight has not " +
                "verified this itself, and confirming firmware does not clear " +
                "this device's red risk: " + risks };
          } else {
            result = { ...result, verdict: "owner-confirmed",
              headline: "Confirmed up to date by you",
              detail: "You checked this device yourself on " + checkedOn +
                " and confirmed it is up to date. DeviceKnight has not verified this itself." };
          }
        }
        const identity = (device.mac || wantName || "device").toLowerCase();
        const record = {
          device: wantName || device.name || device.friendly_name || "Device",
          identity,
          reported: result.reported,
          latestKnown: result.latestKnown,
          verdict: result.verdict,
          checkedAt: new Date().toISOString(),
          status: result.verdict === "cant-tell" ? "guidance-queued" : "answered",
        };
        let deduped = false;
        await writeHomeMerged(store, sessionCode, rec, (latest) => {
          const list = Array.isArray(latest.firmwareChecks) ? latest.firmwareChecks : [];
          const prior = list.find((c) => c.identity === identity && c.reported === record.reported && c.verdict === record.verdict);
          if (prior) { deduped = true; latest.firmwareChecks = list; return; }
          latest.firmwareChecks = [...list, record].slice(-50);
        });
        return json({ ok: true, ...result, queued: record.status === "guidance-queued", deduped });
      }
      if (action === "device-override" || action === "device-override-reset") {
        // Owner rename/retype (Dec 31): free on every plan — it is
        // the owner's own list. Session + CSRF already enforced
        // above; stored keyed by device identity, separate from
        // inventory, so it survives rescans. Empty name/type clears
        // that half; reset clears both (undo to detected). Findings
        // and firmware honesty are preserved in pub()/firmware-check.
        await rateLimit(store, `device-override:${sessionCode}`, 120);
        const wantMac = (cleanStr(body.mac, 40) || "").toLowerCase();
        const wantName = cleanStr(body.device, 120) || "";
        const found = findScannedDevice(rec, wantMac, wantName, { macStrict: true });
        if (found.ambiguous) {
          return fail(409, "more than one device has that name — open the exact device and try again");
        }
        if (action === "device-override-reset") {
          // Reset works even if the device left the last scan: the
          // owner can always take their label back.
          const identity = found.device ? deviceIdentity(found.device)
            : wantMac ? "mac:" + wantMac.replace(/[^0-9a-f]/g, "") : null;
          if (!identity) return fail(404, "device not found in your last scan");
          let removed = false;
          await writeHomeMerged(store, sessionCode, rec, (latest) => {
            const map = cleanOverrides(latest.deviceOverrides);
            removed = identity in map;
            delete map[identity];
            latest.deviceOverrides = map;
          });
          return json({ ok: true, reset: true, removed, override: null });
        }
        if (!found.device) return fail(404, "device not found in your last scan");
        const hasName = Object.hasOwn(body, "name");
        const hasType = Object.hasOwn(body, "type");
        if (!hasName && !hasType) return fail(400, "nothing to change");
        let name; let type;
        if (hasName) {
          if (body.name === null || body.name === "") name = null;
          else {
            name = cleanOwnerName(body.name);
            if (!name) return fail(400, "name must be 1–60 plain characters");
          }
        }
        if (hasType) {
          if (body.type === null || body.type === "") type = null;
          else {
            type = normalizeDeviceType(body.type);
            if (!type) return fail(400, "unknown device type");
          }
        }
        const device = found.device;
        const identity = deviceIdentity(device);
        let saved = null;
        await writeHomeMerged(store, sessionCode, rec, (latest) => {
          const map = cleanOverrides(latest.deviceOverrides);
          const next = { ...(map[identity] || {}) };
          if (hasName) { if (name) next.name = name; else delete next.name; }
          if (hasType) { if (type) next.type = type; else delete next.type; }
          if (!next.name && !next.type) {
            delete map[identity];
            saved = null;
          } else {
            next.at = new Date().toISOString();
            next.source = "owner";
            // Bind maker/model so a swapped no-MAC device cannot
            // inherit the label (same guard as confirmations).
            if (device.manufacturer) next.manufacturer = String(device.manufacturer).slice(0, 80);
            else delete next.manufacturer;
            if (device.model) next.model = String(device.model).slice(0, 120);
            else delete next.model;
            map[identity] = next;
            saved = next;
          }
          latest.deviceOverrides = pruneOverrides(map);
        });
        return json({ ok: true, override: saved
          ? { name: saved.name || null, type: saved.type || null, at: saved.at }
          : null });
      }
      if (action === "manual-confirm" || action === "manual-confirm-undo") {
        if (action === "manual-confirm" && !hasPaidFeatures(rec)) return planRequired();
        // Owner checked the device themselves (owner direction, Dec 30). Stored
        // keyed by device identity, separate from inventory, so it
        // survives rescans; expiry/invalidation in confirmations.mjs.
        await rateLimit(store, `manual-confirm:${sessionCode}`, 60);
        const wantMac = (cleanStr(body.mac, 40) || "").toLowerCase();
        const wantName = cleanStr(body.device, 120) || "";
        const found = findScannedDevice(rec, wantMac, wantName);
        if (found.ambiguous) return fail(409, "more than one device has that name — open the exact device and try again");
        const device = found.device;
        if (!device) return fail(404, "device not found in your last scan");
        const identity = deviceIdentity(device);
        if (action === "manual-confirm-undo") {
          await writeHomeMerged(store, sessionCode, rec, (latest) => {
            const map = { ...(latest.manualConfirmations || {}) };
            delete map[identity];
            latest.manualConfirmations = map;
          });
          return json({ ok: true, undone: true });
        }
        const firmware = cleanStr(body.firmware, 80) || "";
        if (firmware && !/^[A-Za-z0-9][A-Za-z0-9._+\- ]{0,79}$/.test(firmware)) {
          return fail(400, "firmware version looks invalid");
        }
        const conf = makeConfirmation(device, { firmware });
        await writeHomeMerged(store, sessionCode, rec, (latest) => {
          latest.manualConfirmations = pruneConfirmations(
            { ...(latest.manualConfirmations || {}), [identity]: conf });
          latest.confirmationLog = [...(Array.isArray(latest.confirmationLog) ? latest.confirmationLog : []),
            { at: conf.at, kind: "device", identity }].slice(-CONFIRM_CAP);
        });
        return json({ ok: true, confirmation: { at: conf.at, firmware: conf.firmware || null, source: "owner" } });
      }
      if (action === "defender-scan-request") {
        if (!hasPaidFeatures(rec)) return planRequired();
        await rateLimit(store, `defender-scan:${sessionCode}`, 10);
        await writeHomeMerged(store, sessionCode, rec, (latest) => {
          latest.defenderScanQueuedAt = new Date().toISOString();
        });
        return json({ ok: true, defenderScanQueued: true });
      }
      if (action === "firewall-fix-request") {
        if (!hasPaidFeatures(rec)) return planRequired();
        await rateLimit(store, `firewall-fix:${sessionCode}`, 30);
        const fixAction = typeof body.fixAction === "string" ? body.fixAction : "";
        const target = typeof body.target === "string" ? body.target : "";
        // Inverse actions are undo-only, never directly requestable.
        if (!FIREWALL_REQUESTABLE_ACTIONS.includes(fixAction) ||
            !validFirewallTarget(fixAction, target)) {
          return fail(400, "invalid firewall fix");
        }
        const fw = sentinelLatest(rec)?.deep?.firewall;
        if (!firewallFindingMatches(fw, fixAction, target)) {
          return fail(400, "that firewall finding is not in your latest PC check");
        }
        let entry = null; let deduped = false; let full = false;
        await writeHomeMerged(store, sessionCode, rec, (latest) => {
          const queue = cleanFwQueue(latest);
          const existing = queue.find((e) => e.action === fixAction && e.target === target);
          if (existing) { entry = existing; deduped = true; latest.firewallFixQueue = queue; return; }
          if (queue.length >= FW_QUEUE_CAP) { full = true; latest.firewallFixQueue = queue; return; }
          entry = { id: fwFixId(), action: fixAction, target,
            requestedAt: new Date().toISOString() };
          latest.firewallFixQueue = [...queue, entry].slice(-FW_QUEUE_CAP);
        });
        if (full) return fail(400, "too many firewall fixes already queued");
        return json({ ok: true, queued: entry, deduped,
          firewallFixQueue: cleanFwQueue(rec) });
      }
      if (action === "firewall-fix-undo" || action === "firewall-fix-cancel") {
        // Undo/cancel stay available even if the plan lapses, like
        // confirmation undo: the owner can always take a fix back.
        await rateLimit(store, `firewall-fix:${sessionCode}`, 30);
        const id = cleanStr(body.id, 64) || "";
        if (action === "firewall-fix-cancel") {
          let removed = false;
          await writeHomeMerged(store, sessionCode, rec, (latest) => {
            const queue = cleanFwQueue(latest);
            latest.firewallFixQueue = queue.filter((e) => e.id !== id);
            removed = latest.firewallFixQueue.length !== queue.length;
          });
          if (!removed) return fail(404, "queued firewall fix not found");
          // Free/lapsed: don't echo the remaining (paid) queue back —
          // pub() strips it, action responses must too (QA pass 4).
          return json({ ok: true, cancelled: true,
            firewallFixQueue: hasPaidFeatures(rec) ? cleanFwQueue(rec) : [] });
        }
        const log = cleanFwLog(rec);
        // A needs-admin attempt and its later applied retry share the
        // queue id in the log — undo targets the applied entry.
        const applied = log.find((e) => e.id === id && e.result === "applied") ||
          log.find((e) => e.id === id);
        const inverse = firewallUndoFor(applied);
        if (!inverse) return fail(400, "that firewall fix cannot be undone");
        if (log.some((e) => e.undoOf === id && e.result === "applied")) {
          return fail(400, "that firewall fix was already undone");
        }
        let entry = null; let deduped = false; let full = false;
        await writeHomeMerged(store, sessionCode, rec, (latest) => {
          const queue = cleanFwQueue(latest);
          const existing = queue.find((e) => e.action === inverse.action &&
            e.target === inverse.target);
          if (existing) { entry = existing; deduped = true; latest.firewallFixQueue = queue; return; }
          if (queue.length >= FW_QUEUE_CAP) { full = true; latest.firewallFixQueue = queue; return; }
          entry = { id: fwFixId(), action: inverse.action, target: inverse.target,
            requestedAt: new Date().toISOString(), undoOf: id };
          latest.firewallFixQueue = [...queue, entry].slice(-FW_QUEUE_CAP);
        });
        if (full) return fail(400, "too many firewall fixes already queued");
        return json({ ok: true, queued: entry, deduped,
          // Free/lapsed: only the undo entry just requested, never
          // the rest of the paid queue (QA pass 4).
          firewallFixQueue: hasPaidFeatures(rec) ? cleanFwQueue(rec)
            : cleanFwQueue(rec).filter((e) => e.id === entry.id) });
      }
      if (action === "scam-alert-ack") {
        if (!hasPaidFeatures(rec)) return planRequired();
        await rateLimit(store, `scam-ack:${sessionCode}`, 30);
        const scanId = cleanStr(body.scanId, 64) || "";
        const name = cleanStr(body.name, 60) || "";
        const alerts = scamGuardAlerts(sentinelHistory(rec), rec.scamAlertAcks);
        if (!alerts.some((a) => a.scanId === scanId && a.name === name)) {
          return fail(404, "scam guard alert not found");
        }
        await writeHomeMerged(store, sessionCode, rec, (latest) => {
          latest.scamAlertAcks = [...(Array.isArray(latest.scamAlertAcks)
            ? latest.scamAlertAcks : []),
            { scanId, name, at: new Date().toISOString() }].slice(-50);
        });
        return json({ ok: true, acknowledged: true });
      }
      if (action === "tuneup-fix-request") {
        if (!hasPaidFeatures(rec)) return planRequired();
        await rateLimit(store, `tuneup-fix:${sessionCode}`, 30);
        const fixAction = typeof body.fixAction === "string" ? body.fixAction : "";
        const target = typeof body.target === "string" ? body.target : "";
        if (!TUNEUP_REQUESTABLE_ACTIONS.includes(fixAction) ||
            !validStartupTarget(target)) {
          return fail(400, "invalid tune-up fix");
        }
        const heavy = sentinelLatest(rec)?.deep?.tuneup?.startupHeavy || [];
        if (!heavy.some((h) => h.name === target)) {
          return fail(400, "that startup item is not in your latest tune-up report");
        }
        let entry = null; let deduped = false; let full = false;
        await writeHomeMerged(store, sessionCode, rec, (latest) => {
          const queue = cleanTuneupQueue(latest);
          const existing = queue.find((e) => e.action === fixAction && e.target === target);
          if (existing) { entry = existing; deduped = true; latest.tuneupFixQueue = queue; return; }
          if (queue.length >= FW_QUEUE_CAP) { full = true; latest.tuneupFixQueue = queue; return; }
          entry = { id: fwFixId(), action: fixAction, target,
            requestedAt: new Date().toISOString() };
          latest.tuneupFixQueue = [...queue, entry].slice(-FW_QUEUE_CAP);
        });
        if (full) return fail(400, "too many tune-up fixes already queued");
        return json({ ok: true, queued: entry, deduped,
          tuneupFixQueue: cleanTuneupQueue(rec) });
      }
      if (action === "tuneup-fix-undo" || action === "tuneup-fix-cancel") {
        await rateLimit(store, `tuneup-fix:${sessionCode}`, 30);
        const id = cleanStr(body.id, 64) || "";
        if (action === "tuneup-fix-cancel") {
          let removed = false;
          await writeHomeMerged(store, sessionCode, rec, (latest) => {
            const queue = cleanTuneupQueue(latest);
            latest.tuneupFixQueue = queue.filter((e) => e.id !== id);
            removed = latest.tuneupFixQueue.length !== queue.length;
          });
          if (!removed) return fail(404, "queued tune-up fix not found");
          return json({ ok: true, cancelled: true,
            tuneupFixQueue: hasPaidFeatures(rec) ? cleanTuneupQueue(rec) : [] });
        }
        const log = cleanTuneupLog(rec);
        const applied = log.find((e) => e.id === id && e.result === "applied") ||
          log.find((e) => e.id === id);
        const inverse = tuneupUndoFor(applied);
        if (!inverse) return fail(400, "that tune-up fix cannot be undone");
        if (log.some((e) => e.undoOf === id && e.result === "applied")) {
          return fail(400, "that tune-up fix was already undone");
        }
        let entry = null; let deduped = false; let full = false;
        await writeHomeMerged(store, sessionCode, rec, (latest) => {
          const queue = cleanTuneupQueue(latest);
          const existing = queue.find((e) => e.action === inverse.action &&
            e.target === inverse.target);
          if (existing) { entry = existing; deduped = true; latest.tuneupFixQueue = queue; return; }
          if (queue.length >= FW_QUEUE_CAP) { full = true; latest.tuneupFixQueue = queue; return; }
          entry = { id: fwFixId(), action: inverse.action, target: inverse.target,
            requestedAt: new Date().toISOString(), undoOf: id };
          latest.tuneupFixQueue = [...queue, entry].slice(-FW_QUEUE_CAP);
        });
        if (full) return fail(400, "too many tune-up fixes already queued");
        return json({ ok: true, queued: entry, deduped,
          tuneupFixQueue: hasPaidFeatures(rec) ? cleanTuneupQueue(rec)
            : cleanTuneupQueue(rec).filter((e) => e.id === entry.id) });
      }
      if (action === "pc-confirm" || action === "pc-confirm-undo") {
        if (action === "pc-confirm" && !hasPaidFeatures(rec)) return planRequired();
        // Same owner confirmation for the Windows Update PC finding.
        await rateLimit(store, `pc-confirm:${sessionCode}`, 60);
        if (action === "pc-confirm-undo") {
          await writeHomeMerged(store, sessionCode, rec, (latest) => {
            const map = { ...(latest.pcConfirmations || {}) };
            delete map["DK-WIN-UPDATE"];
            latest.pcConfirmations = map;
          });
          return json({ ok: true, undone: true });
        }
        const latest = sentinelLatest(rec);
        const age = latest?.metrics?.windowsUpdateAgeDays;
        const conf = { at: new Date().toISOString(), source: "owner",
          windowsUpdateAgeDays: Number.isFinite(age) ? age : undefined };
        await writeHomeMerged(store, sessionCode, rec, (fresh) => {
          fresh.pcConfirmations = { ...(fresh.pcConfirmations || {}), "DK-WIN-UPDATE": conf };
          fresh.confirmationLog = [...(Array.isArray(fresh.confirmationLog) ? fresh.confirmationLog : []),
            { at: conf.at, kind: "pc-windows-update" }].slice(-CONFIRM_CAP);
        });
        return json({ ok: true, confirmation: { at: conf.at, source: "owner" } });
      }
      if (action === "event-ack") {
        if (!hasPaidFeatures(rec)) return planRequired();
        await rateLimit(store, `event-ack:${sessionCode}`, 60);
        const id = cleanStr(body.id, 40) || "";
        let found = false;
        await writeHomeMerged(store, sessionCode, rec, (latest) => {
          latest.changeEvents = (Array.isArray(latest.changeEvents) ? latest.changeEvents : [])
            .map((e) => e.id === id ? (found = true, { ...e, acknowledged: true }) : e);
        });
        if (!found) return fail(404, "alert not found");
        return json({ ok: true });
      }
      if (action === "export") {
        return json({ ...pub(rec), email: rec.email, exportedAt: new Date().toISOString() });
      }
      if (action === "logout") {
        await destroySession(store, token);
        return json({ ok: true }, 200, { "set-cookie": clearCookie });
      }
      if (action === "delete") {
        if (body.confirm !== "DELETE") return fail(400, "confirmation required");
        const listed = await store.list();
        const blobs = Array.isArray(listed) ? listed : (listed?.blobs || []);
        for (const blob of blobs) {
          const key = blob?.key;
          if (!key || !/^(session|login|login-claim|upload):/.test(key)) continue;
          const linked = await store.get(key, { type: "json" });
          if (linked && linked.homeCode === sessionCode) await store.delete(key);
        }
        await store.delete(sessionCode);
        return json({ ok: true, deleted: true }, 200, { "set-cookie": clearCookie });
      }
      return fail(400, "bad action");
    } catch (err) {
      if (err instanceof BadInput) return fail(err.status || 400, err.message);
      return fail(500, "internal error");
    }
  };
}

export default async (req) => {
  const { getStore } = await import("@netlify/blobs");
  return createHandler(getStore("deviceknight"))(req);
};
