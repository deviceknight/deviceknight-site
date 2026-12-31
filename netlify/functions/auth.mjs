import { createHash, randomBytes } from "node:crypto";
import tls from "node:tls";

export const TOKEN_TTL_MS = 30 * 60 * 1000;
export const hashToken = (t) => createHash("sha256").update(String(t)).digest("hex");
export const newToken = () => randomBytes(32).toString("base64url");

export async function findHomesByEmail(store, email) {
  const want = String(email || "").trim().toLowerCase();
  if (!want.includes("@")) return [];
  const { blobs } = await store.list();
  const homes = [];
  for (const b of blobs || []) {
    if (!/^DK-/i.test(b.key)) continue;
    const rec = await store.get(b.key, { type: "json" });
    if (rec && String(rec.email || "").trim().toLowerCase() === want) homes.push(rec);
  }
  return homes;
}

export async function createLoginToken(store, homeCode, now = Date.now()) {
  const token = newToken();
  await store.setJSON("login:" + hashToken(token), {
    homeCode, created: new Date(now).toISOString(),
    expires: new Date(now + TOKEN_TTL_MS).toISOString(), used: false,
  });
  return token;
}

// DK-203: best-effort atomic consume on a store with no transactions.
// Each attempt writes its own claim marker first, waits briefly so
// concurrent claims land, then every attempt lists all claims and agrees
// on the same deterministic winner (smallest attempt id). Only the winner
// marks the token used and receives the home code; a burned token (winner
// crashes) is recovered by requesting a fresh link. This closes the
// reproduced concurrent-redemption race in-process and across instances
// whose claims land within the settle window; it is not a substitute for
// a transactional store (documented residual risk).
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// Fail closed on a corrupt record: a missing/unparseable expiry is
// expired, never immortal (Date.parse garbage is NaN, and NaN <= now
// is false — QA Dec 31 pass 5).
const unexpired = (rec, now) => {
  // typeof check matters: Date.parse(12345) coerces to year 12345.
  const exp = typeof rec?.expires === "string" ? Date.parse(rec.expires) : NaN;
  return Number.isFinite(exp) && exp > now &&
    typeof rec.homeCode === "string" && rec.homeCode.length > 0;
};

export async function verifyLoginToken(store, token, now = Date.now(), settleMs = 75) {
  if (!token) return null;
  const hash = hashToken(token);
  const key = "login:" + hash;
  const rec = await store.get(key, { type: "json" });
  if (!rec || rec.used || !unexpired(rec, now)) return null;
  const attemptId = newToken();
  const claimPrefix = `login-claim:${hash}:`;
  await store.setJSON(claimPrefix + attemptId, {
    homeCode: rec.homeCode, attemptId, at: new Date(now).toISOString(),
  });
  if (settleMs > 0) await sleep(settleMs);
  let claims = [attemptId];
  if (store.list) {
    const listed = await store.list();
    const blobs = Array.isArray(listed) ? listed : (listed?.blobs || []);
    claims = blobs.map((b) => b?.key).filter((k) => k && k.startsWith(claimPrefix))
      .map((k) => k.slice(claimPrefix.length));
    if (!claims.includes(attemptId)) claims.push(attemptId);
  }
  claims.sort();
  if (claims[0] !== attemptId) return null;
  // Re-read before issuing: a prior sequential redemption may have landed.
  const fresh = await store.get(key, { type: "json" });
  if (!fresh || fresh.used || !unexpired(fresh, now)) return null;
  fresh.used = true; fresh.usedAt = new Date(now).toISOString(); fresh.usedBy = attemptId;
  await store.setJSON(key, fresh);
  return fresh.homeCode;
}

// Minimal SMTP over implicit TLS (Zoho smtp.zoho.com:465). No deps.
export function sendMail({ host = "smtp.zoho.com", port = 465, user, pass, to, subject, text }, connect = tls.connect) {
  return new Promise((resolve, reject) => {
    const sock = connect(port, host, { servername: host });
    let buf = "", step = 0;
    const b64 = (s) => Buffer.from(s).toString("base64");
    const clean = (s) => String(s).replace(/[\r\n]/g, " ");
    const cmds = [
      () => `EHLO deviceknight.com\r\n`,
      () => `AUTH LOGIN\r\n`,
      () => b64(user) + "\r\n",
      () => b64(pass) + "\r\n",
      () => `MAIL FROM:<${clean(user)}>\r\n`,
      () => `RCPT TO:<${clean(to)}>\r\n`,
      () => `DATA\r\n`,
      () => `From: DeviceKnight <${clean(user)}>\r\nTo: ${clean(to)}\r\nSubject: ${clean(subject)}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n${text.replace(/\n\./g, "\n..")}\r\n.\r\n`,
      () => `QUIT\r\n`,
    ];
    sock.setTimeout(15000, () => { sock.destroy(); reject(new Error("smtp timeout")); });
    sock.on("error", reject);
    sock.on("data", (d) => {
      buf += d.toString();
      if (!/\r\n$/.test(buf) || /^\d{3}-/m.test(buf.split("\r\n").slice(-2)[0] || "")) {
        // wait for final line of multiline reply
        const lines = buf.trimEnd().split("\r\n");
        if (!/^\d{3} /.test(lines[lines.length - 1])) return;
      }
      const code = Number(buf.slice(0, 3)); buf = "";
      if (code >= 400) { sock.destroy(); return reject(new Error("smtp " + code)); }
      if (step < cmds.length) sock.write(cmds[step++]());
      else { sock.end(); resolve(true); }
    });
  });
}

export const smtpConfigured = (env = process.env) =>
  Boolean(env && env.ZOHO_SMTP_USER && env.ZOHO_SMTP_PASS);

export async function requestLogin(store, email, env = process.env, mailer = sendMail, homeCode = null) {
  const homes = await findHomesByEmail(store, email);
  const configured = smtpConfigured(env);
  if (!homes.length) return { ok: true, emailConfigured: configured };
  const home = (homeCode && homes.find((h) => h.code === homeCode)) ||
    homes.sort((a, b) => String(b.created).localeCompare(String(a.created)))[0];
  const token = await createLoginToken(store, home.code);
  if (!configured) return { ok: true, emailConfigured: false };
  const link = `https://deviceknight.com/app.html?login=${encodeURIComponent(token)}`;
  try {
    await mailer({
      user: env.ZOHO_SMTP_USER, pass: env.ZOHO_SMTP_PASS,
      host: env.ZOHO_SMTP_HOST || "smtp.zoho.com",
      port: Number(env.ZOHO_SMTP_PORT || 465),
      to: String(email).trim(),
      subject: "Your DeviceKnight sign-in link",
      text: `Tap to open your DeviceKnight dashboard and see your last results:\n\n${link}\n\nThis link works once and expires in 30 minutes. If you did not ask for it, ignore this email.`,
    });
    return { ok: true, emailConfigured: true };
  } catch {
    return { ok: true, emailConfigured: true, emailSent: false };
  }
}

// --- Sessions, household IDs, scoped upload tokens (S01/S02) ---
export const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"; // no lookalikes
export function cryptoCode(groups = 3) {
  const bytes = randomBytes(groups * 4);
  const parts = [];
  for (let g = 0; g < groups; g++) {
    let s = "";
    for (let i = 0; i < 4; i++) s += ALPHABET[bytes[g * 4 + i] % ALPHABET.length];
    parts.push(s);
  }
  return "DK-" + parts.join("-");
}
export const newHouseholdCode = () => cryptoCode(3);       // identifier / support reference
export const newUploadToken = () => cryptoCode(2);          // fits current scanner filename regex; upload-only
export async function createSession(store, homeCode, now = Date.now()) {
  const token = newToken();
  await store.setJSON("session:" + hashToken(token), {
    homeCode, created: new Date(now).toISOString(),
    expires: new Date(now + SESSION_TTL_MS).toISOString(),
  });
  return token;
}
export async function sessionHome(store, token, now = Date.now()) {
  if (!token) return null;
  const rec = await store.get("session:" + hashToken(token), { type: "json" });
  if (!rec || !unexpired(rec, now)) return null;
  return rec.homeCode;
}
export async function destroySession(store, token) {
  if (token && store.delete) await store.delete("session:" + hashToken(token));
}
export const sessionCookie = (token) =>
  `dk_session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL_MS / 1000}`;
export const clearCookie = "dk_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0";
export function cookieToken(req) {
  // DK-208: malformed percent-encoding must be a safe denial, never a 500.
  try {
    const raw = req.headers.get("cookie") || "";
    const m = raw.match(/(?:^|;\s*)dk_session=([^;]+)/);
    return m ? decodeURIComponent(m[1]) : null;
  } catch {
    return null;
  }
}
// Merge-on-write: the caller's `rec` may be a stale snapshot (e.g. a
// dashboard GET that loaded the home just before a scanner upload
// landed). Writing that snapshot back wholesale would silently erase
// the newer inventory — the Round 3 data-loss defect. So every write
// here re-reads the LATEST stored record and applies only the fields
// this operation owns, preserving devices/sentinelReports/etc. as
// stored. Residual: the store has no transactions, so a write landing
// between the re-read and this write can still race; the window is
// now that single round-trip instead of the whole request.
async function mergeHomeFields(store, rec, fields) {
  const latest = (rec.code && await store.get(rec.code, { type: "json" })) || rec;
  const merged = { ...latest, ...fields, code: latest.code || rec.code };
  await store.setJSON(merged.code, merged);
  Object.assign(rec, merged); // keep caller's view current for pub()
  return merged;
}
export async function issueUploadToken(store, rec, extraFields = {}) {
  // Re-read first so rotation deletes the CURRENT index entry, and the
  // merged write below cannot clobber a concurrent upload.
  const latest = (rec.code && await store.get(rec.code, { type: "json" })) || rec;
  if (latest.uploadTokenHash && store.delete) await store.delete("upload:" + latest.uploadTokenHash);
  const token = newUploadToken();
  const uploadTokenHash = hashToken(token);
  // DK-207: the personal download name is kept on the (server-side only)
  // home record so refresh/login can return the SAME pairing instead of
  // rotating the scanner credential. It is never in publicRecord/export.
  // Residual: this is an upload-only credential at rest in the blob store;
  // replace with short-lived pairing when the scanner supports it.
  const downloadName = `DeviceKnight-${token}.exe`;
  await store.setJSON("upload:" + uploadTokenHash, { homeCode: rec.code, created: new Date().toISOString() });
  await mergeHomeFields(store, rec, { ...extraFields, uploadTokenHash, downloadName });
  return token;
}
// Return the existing scanner pairing without rotating it (DK-207).
// Issues one only when the home has none (new or pre-token legacy home).
// A read path (dashboard GET / refresh) must NEVER rewrite the home
// record: when the pairing already exists and the caller has no fields
// to persist, this performs no write at all. Callers that do have
// fields (login-verify marking `verified`) pass them explicitly and
// they are merged onto the latest stored record, never a stale copy.
export async function ensureUploadToken(store, rec, extraFields = {}) {
  if (rec.uploadTokenHash && rec.downloadName) {
    if (Object.keys(extraFields).length) await mergeHomeFields(store, rec, extraFields);
    return rec.downloadName.replace(/^DeviceKnight-/, "").replace(/\.exe$/, "");
  }
  return issueUploadToken(store, rec, extraFields);
}
export async function homeForUploadToken(store, token) {
  if (!token) return null;
  const idx = await store.get("upload:" + hashToken(token), { type: "json" });
  return typeof idx?.homeCode === "string" && idx.homeCode ? idx.homeCode : null;
}
