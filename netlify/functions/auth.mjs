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

export async function verifyLoginToken(store, token, now = Date.now()) {
  if (!token) return null;
  const key = "login:" + hashToken(token);
  const rec = await store.get(key, { type: "json" });
  if (!rec || rec.used || Date.parse(rec.expires) <= now) return null;
  rec.used = true; rec.usedAt = new Date(now).toISOString();
  await store.setJSON(key, rec);
  return rec.homeCode;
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

export async function requestLogin(store, email, env = process.env, mailer = sendMail) {
  const homes = await findHomesByEmail(store, email);
  const configured = Boolean(env.ZOHO_SMTP_USER && env.ZOHO_SMTP_PASS);
  if (!homes.length) return { ok: true, emailConfigured: configured };
  const home = homes.sort((a, b) => String(b.created).localeCompare(String(a.created)))[0];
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
  if (!rec || Date.parse(rec.expires) <= now) return null;
  return rec.homeCode;
}
export async function destroySession(store, token) {
  if (token && store.delete) await store.delete("session:" + hashToken(token));
}
export const sessionCookie = (token) =>
  `dk_session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL_MS / 1000}`;
export const clearCookie = "dk_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0";
export function cookieToken(req) {
  const raw = req.headers.get("cookie") || "";
  const m = raw.match(/(?:^|;\s*)dk_session=([^;]+)/);
  return m ? decodeURIComponent(m[1]) : null;
}
export async function issueUploadToken(store, rec) {
  if (rec.uploadTokenHash && store.delete) await store.delete("upload:" + rec.uploadTokenHash);
  const token = newUploadToken();
  rec.uploadTokenHash = hashToken(token);
  await store.setJSON("upload:" + rec.uploadTokenHash, { homeCode: rec.code, created: new Date().toISOString() });
  await store.setJSON(rec.code, rec);
  return token;
}
export async function homeForUploadToken(store, token) {
  if (!token) return null;
  const idx = await store.get("upload:" + hashToken(token), { type: "json" });
  return idx?.homeCode || null;
}
