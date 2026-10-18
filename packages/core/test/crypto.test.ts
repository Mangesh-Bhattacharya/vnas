import { beforeAll, describe, expect, it } from "vitest";
import {
  AAD, chunkId, deriveRecoveryKeys, derivePasswordKeys, formatRecoveryKey, newIdentity, open, openSealed, parseRecoveryKey,
  random, ready, seal, sealToPublicKey, sign, utf8, verify,
} from "../src/crypto.js";
import { mergeSecret } from "../src/vnas.js";
import { auditVault, generatePassword, passwordStrength } from "../src/hygiene.js";

beforeAll(ready);

describe("crypto", () => {
  it("AEAD round-trips and rejects wrong AAD / tampering", () => {
    const k = random(32);
    const ct = seal(k, utf8("hello"), AAD.itemMeta("a"));
    expect(new TextDecoder().decode(open(k, ct, AAD.itemMeta("a")))).toBe("hello");
    expect(() => open(k, ct, AAD.itemMeta("b"))).toThrow(/decryption failed/); // swapped between items
    ct[ct.length - 1]! ^= 1;
    expect(() => open(k, ct, AAD.itemMeta("a"))).toThrow();
  });

  it("password KDF is deterministic and splits auth/wrap keys", () => {
    const kdf = { alg: "argon2id" as const, salt: random(16), memKiB: 65536, iterations: 3, parallelism: 1 as const };
    const a = derivePasswordKeys("correct horse", kdf), b = derivePasswordKeys("correct horse", kdf);
    expect(a.authKey).toEqual(b.authKey);
    expect(a.authKey).not.toEqual(a.wrapKey);
    expect(derivePasswordKeys("wrong", kdf).authKey).not.toEqual(a.authKey);
  });

  it("recovery key survives formatting", () => {
    const k = random(32);
    const text = formatRecoveryKey(k);
    expect(text).toMatch(/^[A-Z2-9]{7}(-[A-Z2-9]{1,7})+$/);
    expect(parseRecoveryKey(text.toLowerCase().replace(/-/g, " "))).toEqual(k);
    expect(deriveRecoveryKeys(k).authKey).toEqual(deriveRecoveryKeys(parseRecoveryKey(text)).authKey);
  });

  it("sealed boxes and signatures", () => {
    const id = newIdentity();
    const msg = random(32);
    expect(openSealed(sealToPublicKey(msg, id.boxPk), id)).toEqual(msg);
    const sig = sign(msg, id.signSk);
    expect(verify(sig, msg, id.signPk)).toBe(true);
    expect(verify(sig, random(32), id.signPk)).toBe(false);
  });

  it("chunk ids are keyed", () => {
    const data = utf8("same bytes");
    expect(chunkId(random(32), data)).not.toBe(chunkId(random(32), data));
    const k = random(32);
    expect(chunkId(k, data)).toBe(chunkId(k, data));
  });
});

describe("vault", () => {
  it("merges concurrent edits field-by-field", () => {
    const theirs = { type: "login" as const, fields: { username: { value: "a", updatedAt: 1 }, password: { value: "new-remote", updatedAt: 5 } } };
    const mine = { type: "login" as const, fields: { username: { value: "b", updatedAt: 3 }, password: { value: "old", updatedAt: 2 }, totp: { value: "x", updatedAt: 4 } } };
    const m = mergeSecret(theirs, mine);
    expect(m.fields.username!.value).toBe("b");
    expect(m.fields.password!.value).toBe("new-remote");
    expect(m.fields.totp!.value).toBe("x");
  });

  it("flags weak and reused passwords", () => {
    expect(passwordStrength("password1")).toBeLessThan(40);
    expect(passwordStrength(generatePassword(20))).toBeGreaterThan(100);
    const mk = (id: string, name: string, pw: string) => ({ raw: { id } as any, meta: { name }, payload: { type: "login" as const, fields: { password: { value: pw, updatedAt: Date.now() } } } });
    const f = auditVault([mk("1", "bank", "hunter2"), mk("2", "mail", "Tr0ub4dor&3-xyzzy-long!"), mk("3", "shop", "Tr0ub4dor&3-xyzzy-long!")]);
    expect(f.some((x) => x.kind === "weak_password" && x.itemId === "1")).toBe(true);
    expect(f.some((x) => x.kind === "reused_password")).toBe(true);
  });
});
