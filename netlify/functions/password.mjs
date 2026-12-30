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

export async function verifyPassword(password, rec) {
  if (typeof password !== "string" || !rec?.passwordHash || !rec?.passwordSalt) {
    // Spend comparable time so "no such account / no password set"
    // is not distinguishable from "wrong password" by timing.
    await scryptAsync(String(password || ""), randomBytes(16), PARAMS.keylen, PARAMS).catch(() => {});
    return false;
  }
  const params = { ...PARAMS, ...(rec.passwordParams || {}) };
  let derived;
  try {
    derived = Buffer.from(await scryptAsync(
      password, Buffer.from(rec.passwordSalt, "base64"), params.keylen, params));
  } catch {
    return false;
  }
  const expected = Buffer.from(rec.passwordHash, "base64");
  return derived.length === expected.length && timingSafeEqual(derived, expected);
}

export const hasPassword = (rec) => Boolean(rec?.passwordHash && rec?.passwordSalt);
