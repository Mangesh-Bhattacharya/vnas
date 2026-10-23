/**
 * High-level client: accounts, spaces, items, files, sharing. Encrypts on the
 * way out and decrypts on the way in; the server only ever sees ciphertext.
 */
import { Api, type Device, type RawIntakeLink, type RawItem, type RawSpace } from "./api.js";
import {
  AAD, chunkId, defaultKdf, deriveRecoveryKeys, derivePasswordKeys, formatRecoveryKey, fromB64, newIdentity, open,
  openJSON, openSealed, parseRecoveryKey, random, randomId, seal, sealJSON, sealToPublicKey, sign, toB64, toHex, unwrapIdentity,
  utf8, verify, wipe, wrapIdentity, type Identity, type KdfParams,
} from "./crypto.js";

export type ItemKind = RawItem["kind"];
export type SpaceKind = RawSpace["kind"];

export interface ItemMeta {
  name: string;
  mime?: string;
  tags?: string[];
  mtime?: number;
  size?: number;
  [k: string]: unknown;
}

export interface NotePayload { format: "markdown" | "html"; body: string }

/** Vault entries keep a timestamp per field so concurrent edits merge field-by-field. */
export interface SecretField { value: string; updatedAt: number; concealed?: boolean }
export interface SecretPayload { type: "login" | "card" | "apikey" | "note" | "identity"; fields: Record<string, SecretField> }

export interface RecordPayload { schema?: string; data: Record<string, unknown> }

export interface Space { id: string; kind: SpaceKind; name: string; role: RawSpace["role"]; ownerId: string; keyEpoch: number }

export interface DecryptedItem<P = unknown> { raw: RawItem; meta: ItemMeta; payload?: P }

/** A mutation, prepared (encrypted) but not yet sent. The sync engine queues these while offline. */
export type Op =
  | { opId: string; type: "create"; spaceId: string; itemId: string; body: any; plain?: unknown }
  | { opId: string; type: "update"; itemId: string; body: any; plain?: { meta?: ItemMeta; payload?: unknown }; basePayload?: string }
  | { opId: string; type: "delete"; itemId: string; baseRevision: number; purge?: boolean }
  | { opId: string; type: "commit"; itemId: string; spaceId: string; body: any; chunks: { id: string; data: Uint8Array }[] };

export interface SignupResult { userId: string; role: string; recoveryKey: string }

export interface KeyBundle {
  userId: string;
  deviceId: string;
  role: string;
  email: string;
  token: string;
  kdf: { alg: "argon2id"; salt: string; memKiB: number; iterations: number; parallelism: 1 };
  keys: { wrappedAmk: string; wrappedPrivateKeys: string; publicBoxKey: string; publicSignKey: string };
}

export type LoginResult = { kind: "ok"; client: Vnas } | { kind: "mfa"; methods: string[]; verify: (f: { code?: string; recoveryCode?: string }) => Promise<Vnas> };

export const CHUNK = 4 * 1024 * 1024;

export class Vnas {
  private spaceKeys = new Map<string, Map<number, Uint8Array>>(); // spaceId → epoch → key
  private spaceCache = new Map<string, Space>();
  private intakeKeys = new Map<string, { boxPk: Uint8Array; boxSk: Uint8Array }>(); // linkId → unwrapped keypair

  private constructor(
    readonly api: Api,
    readonly userId: string,
    readonly deviceId: string,
    readonly role: string,
    private amk: Uint8Array,
    private id: Identity,
  ) {}

  // ---------------- account ----------------

  static async signup(api: Api, p: { email: string; password: string; inviteCode?: string; kdf?: KdfParams }): Promise<SignupResult> {
    const kdf = p.kdf ?? defaultKdf();
    const pw = derivePasswordKeys(p.password, kdf);
    const amk = random(32);
    const recovery = random(32);
    const rk = deriveRecoveryKeys(recovery);
    const id = newIdentity();
    const spaces = (["drive", "vault", "notes"] as const).map((kind) => {
      const sid = randomId();
      const key = random(32);
      const names = { drive: "My Drive", vault: "Passwords", notes: "Notes" };
      return {
        id: sid, kind,
        encMeta: toB64(sealJSON(key, { name: names[kind] }, AAD.spaceMeta(sid))),
        wrappedSpaceKey: toB64(sealToPublicKey(keyringBytes(new Map([[1, key]])), id.boxPk)),
      };
    });
    const res = await api.signup({
      email: p.email, inviteCode: p.inviteCode,
      kdf: { ...kdf, salt: toB64(kdf.salt) },
      authKey: toB64(pw.authKey), recoveryAuthKey: toB64(rk.authKey),
      wrappedAmk: toB64(seal(pw.wrapKey, amk, AAD.amk)),
      recoveryWrappedAmk: toB64(seal(rk.wrapKey, amk, AAD.amk)),
      publicBoxKey: toB64(id.boxPk), publicSignKey: toB64(id.signPk),
      wrappedPrivateKeys: toB64(wrapIdentity(amk, id)),
      spaces,
    });
    wipe(pw.wrapKey); wipe(amk); wipe(rk.wrapKey); wipe(id.boxSk); wipe(id.signSk);
    const recoveryKey = formatRecoveryKey(recovery);
    wipe(recovery);
    return { ...res, recoveryKey };
  }

  static async login(api: Api, p: { email: string; password: string; device: Device }): Promise<LoginResult> {
    const { kdf } = await api.prelogin(p.email);
    const pw = derivePasswordKeys(p.password, { ...kdf, salt: fromB64(kdf.salt) });
    const res = await api.login({ email: p.email, authKey: toB64(pw.authKey), device: p.device });
    wipe(pw.authKey);
    const finish = (r: any) => {
      api.token = r.token;
      const amk = open(pw.wrapKey, fromB64(r.keys.wrappedAmk), AAD.amk);
      wipe(pw.wrapKey);
      const v = Vnas.fromKeys(api, r, amk);
      v.bundle = { userId: r.userId, deviceId: r.deviceId, role: r.role, email: p.email, kdf, keys: r.keys, token: r.token };
      return v;
    };
    if (res.mfaRequired) {
      return { kind: "mfa", methods: res.methods, verify: async (f) => finish(await api.mfaVerify(res.mfaToken, f)) };
    }
    return { kind: "ok", client: finish(res) };
  }

  /** Recover with the printed recovery key and set a new password. */
  static async recover(api: Api, p: { email: string; recoveryKey: string; newPassword: string; mfaCode?: string; kdf?: KdfParams }): Promise<void> {
    const rk = deriveRecoveryKeys(parseRecoveryKey(p.recoveryKey));
    const ch = await api.request<any>("POST", "/auth/recover/challenge", { email: p.email, recoveryAuthKey: toB64(rk.authKey) });
    const amk = open(rk.wrapKey, fromB64(ch.recoveryWrappedAmk), AAD.amk);
    const kdf = p.kdf ?? defaultKdf();
    const pw = derivePasswordKeys(p.newPassword, kdf);
    await api.request("POST", "/auth/recover/reset", {
      email: p.email, recoveryAuthKey: toB64(rk.authKey), mfaCode: p.mfaCode,
      newAuthKey: toB64(pw.authKey), newKdf: { ...kdf, salt: toB64(kdf.salt) }, newWrappedAmk: toB64(seal(pw.wrapKey, amk, AAD.amk)),
    });
    wipe(amk); wipe(pw.wrapKey); wipe(rk.wrapKey);
  }

  private static fromKeys(api: Api, r: any, amk: Uint8Array): Vnas {
    const boxPk = fromB64(r.keys.publicBoxKey), signPk = fromB64(r.keys.publicSignKey);
    const id = unwrapIdentity(amk, fromB64(r.keys.wrappedPrivateKeys), boxPk, signPk);
    return new Vnas(api, r.userId, r.deviceId, r.role, amk, id);
  }

  /**
   * Everything needed to unlock this account on this device without the server:
   * public KDF params plus ciphertext key blobs (useless without the password).
   * Clients persist it next to their encrypted cache for offline unlock.
   */
  bundle?: KeyBundle;

  /** Unlock from a cached bundle — works fully offline. */
  static unlockOffline(api: Api, b: KeyBundle, password: string): Vnas {
    const pw = derivePasswordKeys(password, { ...b.kdf, salt: fromB64(b.kdf.salt) });
    wipe(pw.authKey);
    const amk = open(pw.wrapKey, fromB64(b.keys.wrappedAmk), AAD.amk); // throws on wrong password
    wipe(pw.wrapKey);
    api.token = b.token;
    const v = Vnas.fromKeys(api, b, amk);
    v.bundle = b;
    return v;
  }

  /** Biometric unlock: the device keeps the AMK in the OS keystore (Keychain / Android Keystore /
   * DPAPI / libsecret), released only after Face ID / fingerprint / Windows Hello. */
  exportUnlockKey(): Uint8Array { return this.amk.slice(); }

  static unlockWithKey(api: Api, b: KeyBundle, amk: Uint8Array): Vnas {
    api.token = b.token;
    const v = Vnas.fromKeys(api, b, amk);
    v.bundle = b;
    return v;
  }

  /** Re-load the encrypted space keyrings cached by a client (offline startup). */
  ingestSpaces(spaces: RawSpace[]): Space[] { return spaces.map((s) => this.ingestSpace(s)); }

  async changePassword(currentPassword: string, newPassword: string, email: string): Promise<void> {
    const { kdf: cur } = await this.api.prelogin(email);
    const old = derivePasswordKeys(currentPassword, { ...cur, salt: fromB64(cur.salt) });
    const kdf = defaultKdf();
    const pw = derivePasswordKeys(newPassword, kdf);
    await this.api.request("POST", "/auth/password", {
      currentAuthKey: toB64(old.authKey), newAuthKey: toB64(pw.authKey),
      newKdf: { ...kdf, salt: toB64(kdf.salt) }, newWrappedAmk: toB64(seal(pw.wrapKey, this.amk, AAD.amk)),
    });
    wipe(old.wrapKey); wipe(pw.wrapKey);
  }

  lock(): void {
    wipe(this.amk); wipe(this.id.boxSk); wipe(this.id.signSk);
    for (const ring of this.spaceKeys.values()) for (const k of ring.values()) wipe(k);
    this.spaceKeys.clear();
    this.api.token = undefined;
  }

  get publicKeys() { return { boxPk: this.id.boxPk, signPk: this.id.signPk }; }

  // ---------------- spaces ----------------

  /** Raw spaces from the last successful spaces() call — cache these for offline startup. */
  lastRawSpaces: RawSpace[] = [];

  async spaces(): Promise<Space[]> {
    const { spaces } = await this.api.spaces();
    this.lastRawSpaces = spaces;
    return spaces.map((s) => this.ingestSpace(s));
  }

  ingestSpace(s: RawSpace): Space {
    const ring = parseKeyring(openSealed(fromB64(s.wrappedSpaceKey), this.id));
    this.spaceKeys.set(s.id, ring);
    // Meta is re-encrypted on rotation, but tolerate a rotation interrupted before that step.
    const epochs = [...ring.keys()].sort((a, b) => b - a);
    let meta: { name: string } | undefined;
    for (const e of epochs) {
      try { meta = openJSON<{ name: string }>(ring.get(e)!, fromB64(s.encMeta), AAD.spaceMeta(s.id)); break; } catch { /* try older */ }
    }
    if (!meta) throw new Error(`cannot decrypt space ${s.id}`);
    const sp: Space = { id: s.id, kind: s.kind, name: meta.name, role: s.role, ownerId: s.ownerId, keyEpoch: s.keyEpoch };
    this.spaceCache.set(s.id, sp);
    return sp;
  }

  async createSpace(kind: SpaceKind, name: string): Promise<Space> {
    const sid = randomId();
    const key = random(32);
    await this.api.createSpace({
      id: sid, kind, encMeta: toB64(sealJSON(key, { name }, AAD.spaceMeta(sid))),
      wrappedSpaceKey: toB64(sealToPublicKey(keyringBytes(new Map([[1, key]])), this.id.boxPk)),
    });
    this.spaceKeys.set(sid, new Map([[1, key]]));
    const sp: Space = { id: sid, kind, name, role: "owner", ownerId: this.userId, keyEpoch: 1 };
    this.spaceCache.set(sid, sp);
    return sp;
  }

  private spaceKey(spaceId: string, epoch?: number): { key: Uint8Array; epoch: number } {
    const ring = this.spaceKeys.get(spaceId);
    if (!ring) throw new Error("space keys not loaded — call spaces() first");
    const e = epoch ?? Math.max(...ring.keys());
    const key = ring.get(e);
    if (!key) throw new Error(`missing space key epoch ${e}`);
    return { key, epoch: e };
  }

  /** Share a space with another user. Verify their fingerprint out-of-band for sensitive vaults. */
  async share(spaceId: string, email: string, role: "editor" | "viewer"): Promise<void> {
    const u = await this.api.lookupUser(email);
    const ring = this.spaceKeys.get(spaceId)!;
    const epoch = Math.max(...ring.keys());
    await this.api.putMember(spaceId, u.id, { role, keyEpoch: epoch, wrappedSpaceKey: toB64(sealToPublicKey(keyringBytes(ring), fromB64(u.publicBoxKey))) });
  }

  /** Remove a member and rotate the space key so content written afterwards is unreadable to them. */
  async unshare(spaceId: string, userId: string): Promise<void> {
    await this.api.removeMember(spaceId, userId);
    await this.rotateSpaceKey(spaceId);
  }

  async rotateSpaceKey(spaceId: string): Promise<void> {
    const ring = new Map(this.spaceKeys.get(spaceId)!);
    const newEpoch = Math.max(...ring.keys()) + 1;
    const key = random(32);
    ring.set(newEpoch, key);
    const { members } = await this.api.members(spaceId);
    await this.api.rotateSpace(spaceId, {
      newEpoch,
      members: members.map((m) => ({ userId: m.userId, wrappedSpaceKey: toB64(sealToPublicKey(keyringBytes(ring), fromB64(m.publicBoxKey))) })),
    });
    this.spaceKeys.set(spaceId, ring);
    const name = this.spaceCache.get(spaceId)?.name ?? "Shared";
    await this.api.request("PUT", `/spaces/${spaceId}`, { encMeta: toB64(sealJSON(key, { name }, AAD.spaceMeta(spaceId))) });

    // Re-key every active intake link too: a member who was removed and once
    // recovered an intake link's private key must not be able to read
    // submissions made through it after this point. Minting a fresh keypair
    // (not just re-wrapping the old one) is what actually revokes them — the
    // link's own URL/token is unaffected, since submitters always fetch the
    // current public key live from GET /intake/{token}.
    const { links } = await this.api.listIntakeLinks(spaceId);
    for (const link of links.filter((l) => !l.revoked)) {
      const kp = newIdentity();
      const wrappedIntakeKey = seal(key, kp.boxSk, AAD.intakeKey(toHex(kp.boxPk), newEpoch));
      await this.api.rotateIntakeLinkKey(link.id, { publicKey: toB64(kp.boxPk), wrappedIntakeKey: toB64(wrappedIntakeKey), keyEpoch: newEpoch });
      wipe(kp.boxSk); wipe(kp.signSk);
    }
  }

  // ---------------- intake links ----------------

  /** Create an intake link: an unauthenticated visitor can submit a record
   * and/or documents into `parentId` without ever seeing the space key. */
  async createIntakeLink(spaceId: string, parentId: string, formSchema: unknown, opts: {
    expiresInHours?: number; maxSubmissions?: number; maxSubmissionBytes?: number;
  } = {}): Promise<{ id: string; token: string; url: string }> {
    const { key, epoch } = this.spaceKey(spaceId);
    const kp = newIdentity(); // only the box half is used; sign keys go unused for intake
    const wrappedIntakeKey = seal(key, kp.boxSk, AAD.intakeKey(toHex(kp.boxPk), epoch));
    const r = await this.api.createIntakeLink(spaceId, {
      parentId, publicKey: toB64(kp.boxPk), wrappedIntakeKey: toB64(wrappedIntakeKey), keyEpoch: epoch, formSchema,
      expiresAt: Math.floor(Date.now() / 1000) + (opts.expiresInHours ?? 24 * 30) * 3600,
      maxSubmissions: opts.maxSubmissions ?? 0, maxSubmissionBytes: opts.maxSubmissionBytes ?? 50 * 1024 * 1024,
    });
    wipe(kp.boxSk); wipe(kp.signSk);
    return r;
  }

  listIntakeLinks(spaceId: string) { return this.api.listIntakeLinks(spaceId); }
  revokeIntakeLink(linkId: string) { return this.api.revokeIntakeLink(linkId); }

  /** Unwrap an intake link's private key so its pending submissions can be
   * decrypted. Call once per link (after listIntakeLinks) before decrypting. */
  ingestIntakeLink(spaceId: string, link: RawIntakeLink): void {
    const { key } = this.spaceKey(spaceId, link.keyEpoch);
    const pk = fromB64(link.publicKey);
    const boxSk = open(key, fromB64(link.wrappedIntakeKey), AAD.intakeKey(toHex(pk), link.keyEpoch));
    this.intakeKeys.set(link.id, { boxPk: pk, boxSk });
  }

  /** Accept a pending intake submission: re-wrap its item key under the
   * space's current epoch and flip it to a normal, synced item. Rejecting
   * needs no dedicated call — just trash() the item as usual. */
  async promoteSubmission(raw: RawItem, opts: { aiIndexable?: boolean } = {}): Promise<DecryptedItem> {
    const ik = this.itemKey(raw); // still unwraps via the intake path at this point
    const { key, epoch } = this.spaceKey(raw.spaceId);
    const wrappedItemKey = seal(key, ik, AAD.itemKey(raw.id, epoch));
    const updated = await this.api.promoteIntakeItem(raw.id, {
      baseRevision: raw.revision, wrappedItemKey: toB64(wrappedItemKey), keyEpoch: epoch, aiIndexable: opts.aiIndexable ?? false,
    });
    return this.decrypt(updated);
  }

  // ---------------- items ----------------

  itemKey(raw: RawItem): Uint8Array {
    if (raw.wrapScheme === "intake") {
      const kp = this.intakeKeys.get(raw.intakeLinkId!);
      if (!kp) throw new Error(`intake link ${raw.intakeLinkId} not loaded — call ingestIntakeLink() first`);
      return openSealed(fromB64(raw.wrappedItemKey), kp);
    }
    const { key } = this.spaceKey(raw.spaceId, raw.keyEpoch);
    return open(key, fromB64(raw.wrappedItemKey), AAD.itemKey(raw.id, raw.keyEpoch));
  }

  decrypt<P = unknown>(raw: RawItem): DecryptedItem<P> {
    const ik = this.itemKey(raw);
    const meta = openJSON<ItemMeta>(ik, fromB64(raw.encMeta), AAD.itemMeta(raw.id));
    const payload = raw.encPayload ? openJSON<P>(ik, fromB64(raw.encPayload), AAD.itemPayload(raw.id)) : undefined;
    return { raw, meta, payload };
  }

  async list(spaceId: string, parentId?: string | null, opts: { trash?: boolean; intake?: "pending" | "all" } = {}): Promise<DecryptedItem[]> {
    const q: Record<string, string> = {};
    if (parentId) q.parent = parentId;
    if (opts.trash) { q.deleted = "only"; q.all = "1"; }
    if (opts.intake) q.intake = opts.intake;
    const { items } = await this.api.listItems(spaceId, q);
    return items.map((i) => this.decrypt(i));
  }

  prepareCreate(spaceId: string, kind: ItemKind, meta: ItemMeta, payload?: unknown, parentId: string | null = null): Op {
    return this.buildCreate(spaceId, kind, meta, payload, parentId).op;
  }

  private buildCreate(spaceId: string, kind: ItemKind, meta: ItemMeta, payload: unknown, parentId: string | null): { op: Op; ik: Uint8Array } {
    const itemId = randomId();
    const { key, epoch } = this.spaceKey(spaceId);
    const ik = random(32);
    const body = {
      id: itemId, parentId, kind, keyEpoch: epoch,
      wrappedItemKey: toB64(seal(key, ik, AAD.itemKey(itemId, epoch))),
      encMeta: toB64(sealJSON(ik, meta, AAD.itemMeta(itemId))),
      encPayload: payload === undefined ? undefined : toB64(sealJSON(ik, payload, AAD.itemPayload(itemId))),
    };
    return { op: { opId: randomId(), type: "create", spaceId, itemId, body, plain: { meta, payload } }, ik };
  }

  prepareUpdate(raw: RawItem, ch: { meta?: ItemMeta; payload?: unknown; parentId?: string | null }): Op {
    const ik = this.itemKey(raw);
    const body: any = { baseRevision: raw.revision };
    if (ch.meta) body.encMeta = toB64(sealJSON(ik, ch.meta, AAD.itemMeta(raw.id)));
    if (ch.payload !== undefined) body.encPayload = toB64(sealJSON(ik, ch.payload, AAD.itemPayload(raw.id)));
    if (ch.parentId === null) body.moveToRoot = true;
    else if (ch.parentId) body.parentId = ch.parentId;
    return { opId: randomId(), type: "update", itemId: raw.id, body, plain: { meta: ch.meta, payload: ch.payload }, basePayload: raw.encPayload };
  }

  prepareDelete(raw: RawItem, purge = false): Op {
    return { opId: randomId(), type: "delete", itemId: raw.id, baseRevision: raw.revision, purge };
  }

  /** Send a prepared op. Throws ApiError (409 conflict, 0 network) for the sync engine to handle. */
  async apply(op: Op): Promise<RawItem | undefined> {
    switch (op.type) {
      case "create": return this.api.createItem(op.spaceId, op.body);
      case "update": return this.api.updateItem(op.itemId, op.body);
      case "delete": await this.api.deleteItem(op.itemId, op.baseRevision, op.purge); return undefined;
      case "commit": {
        const { missing } = await this.api.missingChunks(op.spaceId, op.chunks.map((c) => c.id));
        const need = new Set(missing);
        await pool(op.chunks.filter((c) => need.has(c.id)), 4, (c) => this.api.putChunk(op.spaceId, c.id, c.data));
        return this.api.commitVersion(op.itemId, op.body);
      }
    }
  }

  /**
   * Conflict policy (docs/SYNC.md):
   *  - secrets: merge field-by-field, newest field wins
   *  - notes:   if both sides changed the body, keep the server's and save ours as a conflict copy
   *  - files:   our version becomes current; theirs stays in version history (lossless LWW)
   *  - meta-only edits (rename/move/tags): last writer wins
   *  - delete vs edit: the edit wins, the delete is dropped
   * Returns the rebased op to retry, plus any extra ops (conflict copies), or null to drop.
   */
  resolveConflict(op: Op, current: RawItem): { retry: Op | null; extra: Op[]; note: string } {
    if (op.type === "delete") return { retry: null, extra: [], note: "item was edited elsewhere; delete cancelled" };
    if (op.type === "commit") {
      return { retry: { ...op, body: { ...op.body, baseRevision: current.revision } }, extra: [], note: "file changed elsewhere; the other version is kept in history" };
    }
    if (op.type !== "update") return { retry: null, extra: [], note: "" };
    const theirs = this.decrypt<any>(current);
    const serverPayloadChanged = current.encPayload !== op.basePayload;
    const mine = op.plain ?? {};
    if (mine.payload === undefined || !serverPayloadChanged) {
      return { retry: this.prepareUpdate(current, { meta: mine.meta, payload: mine.payload }), extra: [], note: "rebased" };
    }
    if (current.kind === "secret") {
      const merged = mergeSecret(theirs.payload as SecretPayload, mine.payload as SecretPayload);
      return { retry: this.prepareUpdate(current, { meta: mine.meta, payload: merged }), extra: [], note: "vault entry merged field-by-field" };
    }
    const copyMeta = { ...(mine.meta ?? theirs.meta), name: `${(mine.meta ?? theirs.meta).name} (conflict ${new Date().toISOString().slice(0, 16)})` };
    return { retry: null, extra: [this.prepareCreate(current.spaceId, current.kind, copyMeta, mine.payload, current.parentId)], note: "edited on two devices; your version saved as a conflict copy" };
  }

  // Convenience wrappers for online use (UI code mostly goes through SyncEngine instead).
  async create<P>(spaceId: string, kind: ItemKind, meta: ItemMeta, payload?: P, parentId: string | null = null) {
    return this.decrypt<P>((await this.apply(this.prepareCreate(spaceId, kind, meta, payload, parentId)))!);
  }
  async update<P>(item: DecryptedItem<P>, ch: { meta?: ItemMeta; payload?: P; parentId?: string | null }) {
    return this.decrypt<P>((await this.apply(this.prepareUpdate(item.raw, ch)))!);
  }
  async trash(item: DecryptedItem) { await this.apply(this.prepareDelete(item.raw)); }
  async restore(item: DecryptedItem) { return this.decrypt(await this.api.restoreItem(item.raw.id)); }

  // ---------------- files ----------------

  /** Encrypt a file into chunks + signed manifest. Pass `existing` to add a new version. */
  async prepareFile(spaceId: string, name: string, data: Uint8Array | Blob, opts: { parentId?: string | null; mime?: string; existing?: RawItem } = {}): Promise<{ create?: Op; commit: Op }> {
    let create: Op | undefined;
    const raw = opts.existing;
    const meta: ItemMeta = { name, mime: opts.mime || (data instanceof Blob ? data.type : "") || "application/octet-stream", size: data instanceof Blob ? data.size : data.length, mtime: Date.now() };
    let itemId: string, ik: Uint8Array, version: number, baseRevision: number;
    if (raw) {
      itemId = raw.id; ik = this.itemKey(raw); version = raw.currentVersion + 1; baseRevision = raw.revision;
    } else {
      const built = this.buildCreate(spaceId, "file", meta, undefined, opts.parentId ?? null);
      create = built.op; ik = built.ik; itemId = (create as { itemId: string }).itemId;
      version = 1; baseRevision = -1; // -1 = "the revision my pending create gets"; resolved by apply order
    }
    const size = meta.size!;
    const chunks: { id: string; data: Uint8Array }[] = [];
    const list: { id: string; size: number }[] = [];
    for (let off = 0; off < size || (size === 0 && off === 0); off += CHUNK) {
      const plain = data instanceof Blob ? new Uint8Array(await data.slice(off, off + CHUNK).arrayBuffer()) : data.subarray(off, off + CHUNK);
      const cid = chunkId(ik, plain);
      list.push({ id: cid, size: plain.length });
      if (!chunks.some((c) => c.id === cid)) chunks.push({ id: cid, data: seal(ik, plain, AAD.chunk(itemId, cid)) });
      if (size === 0) break;
    }
    const core = { v: 1, size, chunkSize: CHUNK, chunks: list, signer: this.userId, at: Date.now() };
    const sig = sign(utf8(JSON.stringify(core)), this.id.signSk);
    const commit: Op = {
      opId: randomId(), type: "commit", itemId, spaceId, chunks,
      body: {
        baseRevision, sizeBytes: size, chunks: list.map((c) => c.id),
        encManifest: toB64(sealJSON(ik, { m: core, sig: toB64(sig) }, AAD.manifest(itemId, version))),
        encMeta: toB64(sealJSON(ik, meta, AAD.itemMeta(itemId))),
      },
    };
    return { create, commit };
  }

  async uploadFile(spaceId: string, name: string, data: Uint8Array | Blob, opts: { parentId?: string | null; mime?: string; existing?: RawItem } = {}) {
    const { create, commit } = await this.prepareFile(spaceId, name, data, opts);
    if (create) {
      const created = (await this.apply(create))!;
      (commit as any).body.baseRevision = created.revision;
    }
    return this.decrypt((await this.apply(commit))!);
  }

  /** Download, verify and decrypt a file version (default: current). */
  async downloadFile(raw: RawItem, versionNo = raw.currentVersion, signerKey?: Uint8Array): Promise<Uint8Array> {
    const ik = this.itemKey(raw);
    const v = await this.api.version(raw.id, versionNo);
    const { m, sig } = openJSON<{ m: any; sig: string }>(ik, fromB64(v.encManifest), AAD.manifest(raw.id, versionNo));
    const pk = signerKey ?? (m.signer === this.userId ? this.id.signPk : undefined);
    if (pk && !verify(fromB64(sig), utf8(JSON.stringify(m)), pk)) throw new Error("manifest signature invalid — file may have been tampered with");
    return assemble(m, ik, raw.id, (cid) => this.api.getChunk(raw.spaceId, cid));
  }

  /** Create an end-to-end encrypted share link. The key lives only in the URL fragment. */
  async createLink(raw: RawItem, hours = 72, maxDownloads = 0): Promise<string> {
    const linkKey = random(32);
    const ik = this.itemKey(raw);
    const bundle = seal(linkKey, ik, AAD.link(raw.id));
    const r = await this.api.createLink(raw.id, { encBundle: toB64(bundle), expiresAt: Math.floor(Date.now() / 1000) + hours * 3600, maxDownloads });
    return `${r.url}#${toB64url(linkKey)}::${raw.id}`;
  }
}

/** Open a share link without an account (used by the web client's /s/<token> page). */
export async function openShareLink(api: Api, url: string): Promise<{ meta: ItemMeta; data?: Uint8Array; payload?: unknown }> {
  const u = new URL(url);
  const token = u.pathname.split("/").pop()!;
  const [k, itemId] = u.hash.slice(1).split("::");
  const res = await api.openLink(token);
  const ik = open(fromB64url(k!), fromB64(res.encBundle), AAD.link(itemId!));
  const meta = openJSON<ItemMeta>(ik, fromB64(res.encMeta), AAD.itemMeta(itemId!));
  if (res.encPayload) return { meta, payload: openJSON(ik, fromB64(res.encPayload), AAD.itemPayload(itemId!)) };
  if (!res.version) return { meta };
  const { m } = openJSON<{ m: any }>(ik, fromB64(res.version.encManifest), AAD.manifest(itemId!, res.version.versionNo));
  return { meta, data: await assemble(m, ik, itemId!, (cid) => api.linkChunk(token, cid)) };
}

async function assemble(m: { size: number; chunks: { id: string; size: number }[] }, ik: Uint8Array, itemId: string, fetchChunk: (cid: string) => Promise<Uint8Array>) {
  const out = new Uint8Array(m.size);
  const unique = [...new Set(m.chunks.map((c) => c.id))];
  const plain = new Map<string, Uint8Array>();
  await pool(unique, 4, async (cid) => {
    const p = open(ik, await fetchChunk(cid), AAD.chunk(itemId, cid));
    if (chunkId(ik, p) !== cid) throw new Error("chunk content does not match its id");
    plain.set(cid, p);
  });
  let off = 0;
  for (const c of m.chunks) {
    const p = plain.get(c.id)!;
    if (p.length !== c.size) throw new Error("chunk size mismatch");
    out.set(p, off);
    off += p.length;
  }
  if (off !== m.size) throw new Error("file truncated");
  return out;
}

export function mergeSecret(theirs: SecretPayload, mine: SecretPayload): SecretPayload {
  const fields: Record<string, SecretField> = { ...theirs.fields };
  for (const [k, f] of Object.entries(mine.fields)) {
    if (!fields[k] || f.updatedAt > fields[k]!.updatedAt) fields[k] = f;
  }
  return { type: mine.type, fields };
}

function keyringBytes(ring: Map<number, Uint8Array>): Uint8Array {
  return utf8(JSON.stringify(Object.fromEntries([...ring].map(([e, k]) => [e, toB64(k)]))));
}

function parseKeyring(b: Uint8Array): Map<number, Uint8Array> {
  const obj = JSON.parse(new TextDecoder().decode(b)) as Record<string, string>;
  return new Map(Object.entries(obj).map(([e, k]) => [Number(e), fromB64(k)]));
}

const toB64url = (b: Uint8Array) => toB64(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromB64url = (s: string) => fromB64(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));

export async function pool<T>(items: T[], n: number, fn: (t: T) => Promise<unknown>): Promise<void> {
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    while (i < items.length) await fn(items[i++]!);
  }));
}
