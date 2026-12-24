// DeviceKnight API. Session cookie is the only dashboard credential;
// household codes in URLs/bodies grant nothing. Legacy claim/upload are
// DISABLED by default (DK-201) and only run when LEGACY_CLAIM=on is set
// explicitly by the operator for a controlled migration window.
import { BadInput, LIMITS, validateRegister, validateInventory, publicRecord, cleanStr, validEmail } from "./validate.mjs";
import {
  requestLogin, verifyLoginToken, newHouseholdCode, createSession, sessionHome,
  destroySession, sessionCookie, clearCookie, cookieToken, issueUploadToken,
  ensureUploadToken, homeForUploadToken, hashToken, smtpConfigured, findHomesByEmail,
} from "./auth.mjs";
import { analyzeDevices, summarize } from "./sentry.mjs";

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...headers },
  });
const fail = (status, error) => json({ error }, status);
const pub = (rec) => publicRecord(rec, analyzeDevices, summarize);
const downloadName = (uploadToken) => `DeviceKnight-${uploadToken}.exe`;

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

function clientIp(req) {
  const direct = req.headers.get("x-nf-client-connection-ip");
  if (direct) return direct.trim();
  const forwarded = req.headers.get("x-forwarded-for");
  if (forwarded) return forwarded.split(",")[0].trim() || "unknown";
  return "unknown";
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
        // DK-207: refresh returns the existing pairing, never rotates it.
        const uploadToken = await ensureUploadToken(store, rec);
        return json({ ...pub(rec), downloadName: downloadName(uploadToken) });
      }
      if (req.method !== "POST") return json({ error: "method not allowed" }, 405, { allow: "GET, POST" });

      const contentType = (req.headers.get("content-type") || "").toLowerCase();
      if (!contentType.includes("application/json")) return fail(415, "unsupported media type");
      const text = await req.text();
      if (new TextEncoder().encode(text).length > LIMITS.bodyBytes) return fail(413, "request too large");
      let body;
      try { body = JSON.parse(text); } catch { return fail(400, "invalid request"); }
      if (!body || typeof body !== "object" || Array.isArray(body)) return fail(400, "invalid request");

      const action = body.action;

      if (action === "register") {
        await rateLimit(store, `register:${ip}`, 10);
        const { email, home } = validateRegister(body);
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
        if (requireVerification) {
          const existing = await findHomesByEmail(store, email);
          if (existing.length) {
            await requestLogin(store, email, env);
            return json({ ok: true, pendingVerification: true }, 201);
          }
        }
        let code = null;
        for (let attempt = 0; attempt < 10 && !code; attempt++) {
          const candidate = newHouseholdCode();
          if (!(await store.get(candidate, { type: "json" }))) code = candidate;
        }
        if (!code) throw new Error("could not allocate household code");
        const rec = {
          code, email, home, created: new Date().toISOString(),
          devices: [], scanRequested: true, updateRequests: [],
          verified: false, verificationRequired: requireVerification,
        };
        await store.setJSON(code, rec);
        if (requireVerification) {
          await requestLogin(store, email, env, undefined, code);
          return json({ ok: true, pendingVerification: true }, 201);
        }
        const uploadToken = await issueUploadToken(store, rec);
        const sessionToken = await createSession(store, code);
        return json({ ...pub(rec), downloadName: downloadName(uploadToken) }, 201,
          { "set-cookie": sessionCookie(sessionToken) });
      }

      if (action === "login-request") {
        await rateLimit(store, `login-request:${ip}`, 10);
        const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
        if (!validEmail(email)) return json({ ok: true });
        await requestLogin(store, email, env);
        return json({ ok: true });
      }

      if (action === "login-verify") {
        await rateLimit(store, `login-verify:${ip}`, 20);
        const homeCode = await verifyLoginToken(store, cleanStr(body.token, 200));
        if (!homeCode) return fail(401, "unauthorized");
        const rec = await store.get(homeCode, { type: "json" });
        if (!rec) return fail(401, "unauthorized");
        // DK-202: redeeming the emailed link proves mailbox ownership.
        rec.verified = true;
        rec.verifiedAt = new Date().toISOString();
        // DK-207: sign-in must not rotate the enrolled scanner credential.
        const uploadToken = await ensureUploadToken(store, rec);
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
        rec.devices = validateInventory(body.inventory);
        rec.updated = new Date().toISOString();
        rec.scanRequested = false;
        await store.setJSON(rec.code || homeCode || presented, rec);
        return json({ ok: true, count: rec.devices.length });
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

      if (action === "download-token") {
        const uploadToken = await issueUploadToken(store, rec);
        return json({ downloadName: downloadName(uploadToken) });
      }
      if (action === "scan") {
        rec.scanRequested = true;
        await store.setJSON(sessionCode, rec);
        return json(pub(rec));
      }
      if (action === "update-request") {
        const raw = cleanStr(body.device, 120);
        const request = {
          device: raw && raw.trim() ? raw : "Device",
          requested: new Date().toISOString(),
          status: "queued",
        };
        rec.updateRequests = [...(rec.updateRequests || []), request].slice(-50);
        await store.setJSON(sessionCode, rec);
        return json({ ok: true, request });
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
