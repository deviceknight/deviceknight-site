// DeviceKnight API. Session cookie is the only dashboard credential;
// household codes in URLs/bodies grant nothing except the gated legacy claim.
import { BadInput, LIMITS, validateRegister, validateInventory, publicRecord, cleanStr, validEmail } from "./validate.mjs";
import {
  requestLogin, verifyLoginToken, newHouseholdCode, createSession, sessionHome,
  destroySession, sessionCookie, clearCookie, cookieToken, issueUploadToken,
  homeForUploadToken, hashToken,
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

async function rateLimit(store, key, max, windowMs = 3600000) {
  const blobKey = "rl:" + hashToken(key);
  const now = Date.now();
  const prev = await store.get(blobKey, { type: "json" });
  const rec = !prev || typeof prev.start !== "number" || now - prev.start >= windowMs
    ? { start: now, count: 1 }
    : { start: prev.start, count: (Number(prev.count) || 0) + 1 };
  await store.setJSON(blobKey, rec);
  if (rec.count > max) throw new BadInput("too many requests", 429);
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
        return json(pub(rec));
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
        let code = null;
        for (let attempt = 0; attempt < 10 && !code; attempt++) {
          const candidate = newHouseholdCode();
          if (!(await store.get(candidate, { type: "json" }))) code = candidate;
        }
        if (!code) throw new Error("could not allocate household code");
        const rec = {
          code, email, home, created: new Date().toISOString(),
          devices: [], scanRequested: true, updateRequests: [],
        };
        await store.setJSON(code, rec);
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
        const uploadToken = await issueUploadToken(store, rec);
        const sessionToken = await createSession(store, homeCode);
        return json({ ...pub(rec), downloadName: downloadName(uploadToken) }, 200,
          { "set-cookie": sessionCookie(sessionToken) });
      }

      if (action === "legacy-claim") {
        if (env.LEGACY_CLAIM === "off") return fail(401, "unauthorized");
        await rateLimit(store, `legacy-claim:${ip}`, 10);
        const code = cleanStr(body.code, 40);
        if (!code || !/^DK-/i.test(code)) return fail(401, "unauthorized");
        const rec = await store.get(code, { type: "json" });
        if (!rec) return fail(401, "unauthorized");
        const uploadToken = await issueUploadToken(store, rec);
        const sessionToken = await createSession(store, code);
        return json({ ...pub(rec), downloadName: downloadName(uploadToken) }, 200,
          { "set-cookie": sessionCookie(sessionToken) });
      }

      if (action === "upload") {
        const presented = cleanStr(body.token || body.code, 100);
        await rateLimit(store, `upload:${hashToken(presented || "")}`, 60);
        const homeCode = presented ? await homeForUploadToken(store, presented) : null;
        let rec = homeCode ? await store.get(homeCode, { type: "json" }) : null;
        if (!rec && presented) {
          const candidate = await store.get(presented, { type: "json" });
          if (candidate && !candidate.uploadTokenHash) rec = candidate;
        }
        if (!rec) return fail(401, "unauthorized");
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
          if (!key || !/^(session|login|upload):/.test(key)) continue;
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
