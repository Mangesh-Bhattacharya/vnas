/**
 * Security hygiene checks that run locally on decrypted data. Results — never
 * the secrets themselves — may be shown to the AI assistant (docs/AI.md §3).
 */
import type { DecryptedItem, SecretPayload } from "./vnas.js";

export interface Finding {
  severity: "info" | "warning" | "critical";
  kind: "weak_password" | "reused_password" | "old_password" | "link_no_limit" | "broad_share" | "mfa_off";
  itemId?: string;
  message: string;
}

/** Rough entropy estimate (bits) with penalties for common patterns. Pair with zxcvbn in the UI for detail. */
export function passwordStrength(pw: string): number {
  if (!pw) return 0;
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
  let bits = pw.length * Math.log2(Math.max(pool, 1));
  if (/(.)\1{2,}/.test(pw)) bits -= 10;
  if (/^(?:password|qwerty|letmein|admin|welcome|iloveyou|monkey|dragon)/i.test(pw)) bits = Math.min(bits, 10);
  if (/(?:0123|1234|2345|3456|4567|5678|6789|abcd)/i.test(pw)) bits -= 10;
  if (/(19|20)\d\d$/.test(pw)) bits -= 6;
  return Math.max(0, Math.round(bits));
}

export function auditVault(entries: DecryptedItem<SecretPayload>[], now = Date.now()): Finding[] {
  const out: Finding[] = [];
  const seen = new Map<string, string[]>();
  for (const e of entries) {
    const pw = e.payload?.fields.password;
    if (!pw?.value) continue;
    const bits = passwordStrength(pw.value);
    if (bits < 40) out.push({ severity: "critical", kind: "weak_password", itemId: e.raw.id, message: `"${e.meta.name}" has a weak password (~${bits} bits)` });
    else if (bits < 60) out.push({ severity: "warning", kind: "weak_password", itemId: e.raw.id, message: `"${e.meta.name}" password could be stronger (~${bits} bits)` });
    if (now - pw.updatedAt > 365 * 864e5) out.push({ severity: "info", kind: "old_password", itemId: e.raw.id, message: `"${e.meta.name}" password is over a year old` });
    seen.set(pw.value, [...(seen.get(pw.value) ?? []), e.meta.name]);
  }
  for (const names of seen.values()) {
    if (names.length > 1) out.push({ severity: "critical", kind: "reused_password", message: `Same password reused across: ${names.join(", ")}` });
  }
  return out;
}

/** Strong random password from a CSPRNG (rejection sampling avoids modulo bias). */
export function generatePassword(length = 20, sets = { lower: true, upper: true, digits: true, symbols: true }): string {
  const chars = (sets.lower ? "abcdefghijkmnopqrstuvwxyz" : "") + (sets.upper ? "ABCDEFGHJKLMNPQRSTUVWXYZ" : "") +
    (sets.digits ? "23456789" : "") + (sets.symbols ? "!@#$%^&*-_=+?" : "");
  const out: string[] = [];
  const buf = new Uint8Array(1);
  const limit = 256 - (256 % chars.length);
  while (out.length < length) {
    crypto.getRandomValues(buf);
    if (buf[0]! < limit) out.push(chars[buf[0]! % chars.length]!);
  }
  return out.join("");
}
