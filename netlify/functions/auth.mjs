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
