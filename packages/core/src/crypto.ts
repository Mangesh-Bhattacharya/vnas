/**
 * vNAS client-side cryptography. Every byte of user content is encrypted here,
 * before it leaves the device. Primitives (all libsodium, audited):
 *
 *   Argon2id               password → master secret            crypto_pwhash
 *   BLAKE2b KDF            master → auth key / wrap key         crypto_kdf_derive_from_key
 *   XChaCha20-Poly1305     all symmetric encryption (AEAD)      crypto_aead_xchacha20poly1305_ietf
 *   X25519 sealed boxes    sharing space keys with other users  crypto_box_seal
 *   Ed25519                signing file manifests               crypto_sign_detached
 *   keyed BLAKE2b-256      content-derived chunk ids            crypto_generichash
 *
 * Key hierarchy (docs/SECURITY.md §2):
 *   password ─Argon2id─► master ─┬─► authKey  (sent to server, which stores only its hash)
 *                                └─► wrapKey ─► AMK (account master key, random)
 *   recovery key ─────────────────┬─► recoveryAuthKey
 *                                 └─► recoveryWrapKey ─► AMK
 *   AMK ─► private keys (X25519 box, Ed25519 sign)
 *   box keypair ◄─sealed─ space key (one per drive/vault/notebook/shared folder, per member)
 *   space key ─► item key (one per item) ─► item metadata, payload, file chunks, manifest
 *
 * Every ciphertext carries associated data naming what it is and which id it
 * belongs to, so a malicious server cannot swap ciphertexts between items.
 */
import _sodium from "libsodium-wrappers-sumo";

let sodium: typeof _sodium;

export async function ready(): Promise<void> {
  await _sodium.ready;
  sodium = _sodium;
}

function s(): typeof _sodium {
  if (!sodium) throw new Error("call await ready() before using crypto");
  return sodium;
}

export interface KdfParams {
  alg: "argon2id";
  salt: Uint8Array;
  memKiB: number;
  iterations: number;
  parallelism: 1;
}

/** 128 MiB / 3 passes: ~0.5–1s on a laptop, acceptable on phones. Server rejects < 64 MiB. */
export function defaultKdf(): KdfParams {
  return { alg: "argon2id", salt: random(16), memKiB: 128 * 1024, iterations: 3, parallelism: 1 };
}

export const random = (n: number): Uint8Array => s().randombytes_buf(n);
export const randomId = (): string => s().to_hex(random(16));
export const toB64 = (b: Uint8Array): string => s().to_base64(b, s().base64_variants.ORIGINAL);
export const fromB64 = (x: string): Uint8Array => s().from_base64(x, s().base64_variants.ORIGINAL);
export const toHex = (b: Uint8Array): string => s().to_hex(b);
export const utf8 = (x: string): Uint8Array => new TextEncoder().encode(x);
export const fromUtf8 = (b: Uint8Array): string => new TextDecoder().decode(b);

export function wipe(b: Uint8Array | undefined): void {
  if (b) s().memzero(b);
}

// ---------- password & recovery ----------

export interface PasswordKeys {
  authKey: Uint8Array;
  wrapKey: Uint8Array;
}

export function derivePasswordKeys(password: string, kdf: KdfParams): PasswordKeys {
  const so = s();
  const master = so.crypto_pwhash(32, password.normalize("NFKC"), kdf.salt, kdf.iterations, kdf.memKiB * 1024, so.crypto_pwhash_ALG_ARGON2ID13);
  const keys = {
    authKey: so.crypto_kdf_derive_from_key(32, 1, "vnasauth", master),
    wrapKey: so.crypto_kdf_derive_from_key(32, 2, "vnasauth", master),
  };
  wipe(master);
  return keys;
}

export function deriveRecoveryKeys(recoveryKey: Uint8Array): PasswordKeys {
  const so = s();
  return {
    authKey: so.crypto_kdf_derive_from_key(32, 1, "vnasrcvr", recoveryKey),
    wrapKey: so.crypto_kdf_derive_from_key(32, 2, "vnasrcvr", recoveryKey),
  };
}

/** Recovery key as 8 groups of base32 for the user to print/store offline. */
export function formatRecoveryKey(k: Uint8Array): string {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // no 0/O/1/I
  let bits = 0, val = 0, out = "";
  for (const byte of k) {
    val = (val << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(val >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(val << (5 - bits)) & 31];
  return out.match(/.{1,7}/g)!.join("-");
}

export function parseRecoveryKey(text: string): Uint8Array {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const clean = text.toUpperCase().replace(/[^A-Z0-9]/g, "");
  const out: number[] = [];
  let bits = 0, val = 0;
  for (const c of clean) {
    const i = alphabet.indexOf(c);
    if (i < 0) throw new Error("invalid recovery key character");
    val = (val << 5) | i;
    bits += 5;
    if (bits >= 8) {
      out.push((val >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  if (out.length < 32) throw new Error("recovery key too short");
  return new Uint8Array(out.slice(0, 32));
}

// ---------- AEAD envelope: 0x01 || nonce(24) || ciphertext+tag ----------

const V1 = 1;

export function seal(key: Uint8Array, plaintext: Uint8Array, aad: string): Uint8Array {
  const so = s();
  const nonce = random(so.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  const ct = so.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, utf8(aad), null, nonce, key);
  const out = new Uint8Array(1 + nonce.length + ct.length);
  out[0] = V1;
  out.set(nonce, 1);
  out.set(ct, 1 + nonce.length);
  return out;
}

export function open(key: Uint8Array, envelope: Uint8Array, aad: string): Uint8Array {
  const so = s();
  const n = so.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
  if (envelope[0] !== V1 || envelope.length < 1 + n + 16) throw new Error("unsupported or corrupt ciphertext");
  try {
    return so.crypto_aead_xchacha20poly1305_ietf_decrypt(null, envelope.subarray(1 + n), utf8(aad), envelope.subarray(1, 1 + n), key);
  } catch {
    throw new Error(`decryption failed (${aad.split(":").slice(0, 2).join(":")}) — wrong key or tampered data`);
  }
}

export const sealJSON = (key: Uint8Array, v: unknown, aad: string) => seal(key, utf8(JSON.stringify(v)), aad);
export const openJSON = <T>(key: Uint8Array, env: Uint8Array, aad: string): T => JSON.parse(fromUtf8(open(key, env, aad))) as T;

// AAD labels — one place, so client and docs agree.
export const AAD = {
  amk: "vnas:amk",
  privateKeys: "vnas:privkeys",
  spaceKeyring: (spaceId: string) => `vnas:space-keyring:${spaceId}`,
  spaceMeta: (spaceId: string) => `vnas:space-meta:${spaceId}`,
  itemKey: (itemId: string, epoch: number) => `vnas:item-key:${itemId}:${epoch}`,
  itemMeta: (itemId: string) => `vnas:item-meta:${itemId}`,
  itemPayload: (itemId: string) => `vnas:item-payload:${itemId}`,
  chunk: (itemId: string, chunkId: string) => `vnas:chunk:${itemId}:${chunkId}`,
  manifest: (itemId: string, version: number) => `vnas:manifest:${itemId}:${version}`,
  link: (itemId: string) => `vnas:link:${itemId}`,
  /** Wraps an intake link's private key under the space key (see intake.ts). */
  intakeKey: (linkId: string, epoch: number) => `vnas:intake-key:${linkId}:${epoch}`,
};

// ---------- asymmetric ----------

export interface Identity {
  boxPk: Uint8Array;
  boxSk: Uint8Array;
  signPk: Uint8Array;
  signSk: Uint8Array;
}

export function newIdentity(): Identity {
  const so = s();
  const box = so.crypto_box_keypair();
  const sign = so.crypto_sign_keypair();
  return { boxPk: box.publicKey, boxSk: box.privateKey, signPk: sign.publicKey, signSk: sign.privateKey };
}

export function wrapIdentity(amk: Uint8Array, id: Identity): Uint8Array {
  const buf = new Uint8Array(32 + 64);
  buf.set(id.boxSk, 0);
  buf.set(id.signSk, 32);
  const out = seal(amk, buf, AAD.privateKeys);
  wipe(buf);
  return out;
}

export function unwrapIdentity(amk: Uint8Array, wrapped: Uint8Array, boxPk: Uint8Array, signPk: Uint8Array): Identity {
  const buf = open(amk, wrapped, AAD.privateKeys);
  return { boxPk, signPk, boxSk: buf.slice(0, 32), signSk: buf.slice(32, 96) };
}

/** Seal a space key (or, for intake links, an item key) to a recipient's public box key.
 * The sender needs no identity of their own — this is how an anonymous intake
 * submitter, with no vNAS account, can still encrypt to a space member. */
export const sealToPublicKey = (msg: Uint8Array, pk: Uint8Array) => s().crypto_box_seal(msg, pk);
export const openSealed = (ct: Uint8Array, id: { boxPk: Uint8Array; boxSk: Uint8Array }) => s().crypto_box_seal_open(ct, id.boxPk, id.boxSk);

export const sign = (msg: Uint8Array, sk: Uint8Array) => s().crypto_sign_detached(msg, sk);
export const verify = (sig: Uint8Array, msg: Uint8Array, pk: Uint8Array) => s().crypto_sign_verify_detached(sig, msg, pk);

/** Short fingerprint users compare out-of-band before sharing sensitive spaces. */
export function fingerprint(boxPk: Uint8Array, signPk: Uint8Array): string {
  const h = s().crypto_generichash(16, new Uint8Array([...boxPk, ...signPk]), null);
  return toHex(h).match(/.{4}/g)!.join(" ");
}

// ---------- content ----------

/** Deterministic per-item chunk id: equal plaintext chunks of the same item dedupe;
 * keyed with the item key, so the server cannot confirm known content. */
export function chunkId(itemKey: Uint8Array, chunk: Uint8Array): string {
  return toHex(s().crypto_generichash(32, chunk, itemKey));
}

export const sha256Hex = (b: Uint8Array) => toHex(s().crypto_hash_sha256(b));
