// Email + password credentials (Dec 30 simple sign-in fix).
// scrypt with a per-home random salt; only hash + salt + params are
// stored on the home record, and publicRecord/export never include them.
import { randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";

const scryptAsync = promisify(scrypt);

// 8 characters minimum: short enough for non-technical users to manage,
// long enough to matter. No composition rules (they push people to
// reuse); rate limits + scrypt do the heavy lifting.
export const PASSWORD_MIN = 8;
export const PASSWORD_MAX = 128;
const PARAMS = { N: 16384, r: 8, p: 1, keylen: 64 };

export function passwordProblem(password) {
  if (typeof password !== "string" || password.length < PASSWORD_MIN) {
    return `password must be at least ${PASSWORD_MIN} characters`;
  }
  if (password.length > PASSWORD_MAX) return "password is too long";
  return null;
}

export async function hashPassword(password) {
  const salt = randomBytes(16);
  const derived = await scryptAsync(password, salt, PARAMS.keylen, PARAMS);
  return {
    passwordAlgo: "scrypt",
    passwordSalt: salt.toString("base64"),
    passwordHash: Buffer.from(derived).toString("base64"),
    passwordParams: { ...PARAMS },
  };
}

// Stored params are server-written, but a corrupt record must not be
// able to turn one login attempt into unbounded scrypt work: only
// sane ranges verify, anything else fails closed (QA Dec 31 pass 5).
function saneParams(p) {
  const params = { ...PARAMS, ...(p && typeof p === "object" ? p : {}) };
  const { N, r, p: par, keylen } = params;
  const ok = Number.isInteger(N) && N >= 1024 && N <= 65536 &&
    (N & (N - 1)) === 0 &&
    Number.isInteger(r) && r >= 1 && r <= 16 &&
    Number.isInteger(par) && par >= 1 && par <= 4 &&
    Number.isInteger(keylen) && keylen >= 32 && keylen <= 128;
  return ok ? { N, r, p: par, keylen } : null;
}

export async function verifyPassword(password, rec) {
  const params = saneParams(rec?.passwordParams);
  const salt = typeof rec?.passwordSalt === "string"
    ? Buffer.from(rec.passwordSalt, "base64") : null;
  const expected = typeof rec?.passwordHash === "string"
    ? Buffer.from(rec.passwordHash, "base64") : null;
  if (typeof password !== "string" || password.length > PASSWORD_MAX ||
      !params || !salt || salt.length < 8 || salt.length > 64 ||
      !expected || expected.length < 16 || expected.length > 128) {
    // Spend comparable (bounded) time so "no such account / no
    // password set / over-long password" is not distinguishable from
    // "wrong password" by timing.
    await scryptAsync(String(password || "").slice(0, PASSWORD_MAX),
      randomBytes(16), PARAMS.keylen, PARAMS).catch(() => {});
    return false;
  }
  let derived;
  try {
    derived = Buffer.from(await scryptAsync(password, salt, params.keylen, params));
  } catch {
    return false;
  }
  return derived.length === expected.length && timingSafeEqual(derived, expected);
}

export const hasPassword = (rec) => Boolean(rec?.passwordHash && rec?.passwordSalt);
