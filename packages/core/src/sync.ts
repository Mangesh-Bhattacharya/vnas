/**
 * Offline-first sync engine (docs/SYNC.md).
 *
 * Writes are prepared (encrypted) immediately, applied optimistically to the
 * local cache, and queued in a durable outbox. When online the engine flushes
 * the outbox in order, then pulls the server change feed from its cursor.
 * The local cache stores the same ciphertext the server holds, so a stolen
 * device's cache is useless without the unlock key from the OS keystore.
 */
import { ApiError, type Change, type RawItem } from "./api.js";
import type { Op, Vnas } from "./vnas.js";

export interface LocalStore {
  getMeta<T>(key: string): Promise<T | undefined>;
  setMeta(key: string, value: unknown): Promise<void>;
  putItem(item: RawItem): Promise<void>;
  getItem(id: string): Promise<RawItem | undefined>;
  removeItem(id: string): Promise<void>;
  itemsInSpace(spaceId: string): Promise<RawItem[]>;
  dropSpace(spaceId: string): Promise<void>;
  outbox(): Promise<Op[]>;
  pushOp(op: Op): Promise<void>;
  replaceOp(op: Op): Promise<void>;
  removeOp(opId: string): Promise<void>;
}

export interface SyncEvents {
  onConflict?: (itemId: string, note: string) => void;
  onError?: (op: Op, err: ApiError) => void;
  onChange?: (spaceIds: Set<string>) => void;
  onStatus?: (s: { online: boolean; pending: number; syncing: boolean }) => void;
}

export class SyncEngine {
  online = true;
  private syncing = false;
  private again = false;
  private running?: Promise<void>;
  private timer?: ReturnType<typeof setInterval>;
  private knownRev = new Map<string, number>(); // itemId → server revision learned during this flush

  constructor(private vnas: Vnas, private store: LocalStore, private ev: SyncEvents = {}) {}

  /** Queue a write. Returns immediately; works offline. */
  async enqueue(op: Op): Promise<void> {
    await this.optimistic(op);
    await this.store.pushOp(op);
    this.status();
    void this.sync();
  }

  private async optimistic(op: Op): Promise<void> {
    const now = Math.floor(Date.now() / 1000);
    if (op.type === "create") {
      await this.store.putItem({
        id: op.itemId, spaceId: op.spaceId, parentId: op.body.parentId ?? null, kind: op.body.kind,
        encMeta: op.body.encMeta, wrappedItemKey: op.body.wrappedItemKey, keyEpoch: op.body.keyEpoch, encPayload: op.body.encPayload,
        currentVersion: 0, sizeBytes: 0, revision: -1, deletedAt: null, createdAt: now, updatedAt: now, updatedBy: this.vnas.userId,
        wrapScheme: "space", aiIndexable: true,
      });
      return;
    }
    const cur = await this.store.getItem(op.itemId);
    if (!cur) return;
    if (op.type === "update") {
      await this.store.putItem({
        ...cur, revision: -1, updatedAt: now,
        encMeta: op.body.encMeta ?? cur.encMeta, encPayload: op.body.encPayload ?? cur.encPayload,
        parentId: op.body.moveToRoot ? null : op.body.parentId ?? cur.parentId,
      });
    } else if (op.type === "delete") {
      if (op.purge) await this.store.removeItem(op.itemId);
      else await this.store.putItem({ ...cur, deletedAt: now, revision: -1 });
    } else if (op.type === "commit") {
      await this.store.putItem({ ...cur, encMeta: op.body.encMeta ?? cur.encMeta, sizeBytes: op.body.sizeBytes, revision: -1 });
    }
  }

  /** Push pending writes, then pull remote changes. Safe to call often: concurrent
   * callers share the running pass, which repeats once if work arrived meanwhile. */
  sync(): Promise<void> {
    if (this.running) { this.again = true; return this.running; }
    this.running = this.run().finally(() => { this.running = undefined; this.status(); });
    return this.running;
  }

  private async run(): Promise<void> {
    this.syncing = true;
    this.status();
    try {
      do {
        this.again = false;
        await this.flush();
        if (this.online) await this.pull();
      } while (this.again && this.online);
    } finally {
      this.syncing = false;
    }
  }

  private async flush(): Promise<void> {
    this.knownRev.clear();
    for (const op of await this.store.outbox()) {
      const ready = await this.rebase(op);
      try {
        const result = await this.vnas.apply(ready);
        this.online = true;
        await this.store.removeOp(op.opId);
        if (result) { this.knownRev.set(result.id, result.revision); await this.store.putItem(result); }
        else if (op.type === "delete") {
          if (op.purge) await this.store.removeItem(op.itemId);
          else this.knownRev.delete(op.itemId); // fresh state arrives via pull
        }
      } catch (e) {
        if (!(e instanceof ApiError)) throw e;
        if (e.isNetwork || e.status >= 500 || e.status === 429) { this.online = !e.isNetwork; return; } // retry later, keep order
        this.online = true; // the server answered
        await this.store.removeOp(op.opId);
        if (e.isConflict && e.details?.current) {
          const cur = e.details.current as RawItem;
          const r = this.vnas.resolveConflict(ready, cur);
          await this.store.putItem(cur);
          this.knownRev.set(cur.id, cur.revision);
          for (const x of r.extra) { await this.optimistic(x); await this.store.pushOp(x); }
          if (r.retry) await this.store.pushOp(r.retry);
          if (r.retry || r.extra.length) this.again = true;
          this.ev.onConflict?.(op.itemId, r.note);
        } else if (e.status === 409 && e.code === "exists") {
          // A create that already landed (we crashed before removing it from the outbox).
        } else {
          this.ev.onError?.(op, e);
        }
      }
    }
  }

  /** Fill in baseRevision = -1 (written against our own not-yet-synced state). */
  private async rebase(op: Op): Promise<Op> {
    const base = op.type === "delete" ? op.baseRevision : op.type === "create" ? 0 : op.body.baseRevision;
    if (base !== -1) return op;
    const rev = this.knownRev.get(op.itemId) ?? (await this.store.getItem(op.itemId))?.revision ?? -1;
    if (op.type === "delete") return { ...op, baseRevision: rev };
    if (op.type === "update" || op.type === "commit") return { ...op, body: { ...op.body, baseRevision: rev } } as Op;
    return op;
  }

  private async pull(): Promise<void> {
    const pending = new Set((await this.store.outbox()).map((o) => o.itemId));
    const touched = new Set<string>();
    let cursor = (await this.store.getMeta<number>("cursor")) ?? 0;
    try {
      for (;;) {
        const page = await this.vnas.api.changes(cursor);
        await this.applyChanges(page.changes, pending, touched);
        cursor = page.cursor;
        await this.store.setMeta("cursor", cursor);
        if (!page.hasMore) break;
      }
      this.online = true;
    } catch (e) {
      if (e instanceof ApiError && (e.isNetwork || e.status >= 500)) { this.online = !e.isNetwork; return; }
      throw e;
    }
    if (touched.size) this.ev.onChange?.(touched);
  }

  private async applyChanges(changes: Change[], pending: Set<string>, touched: Set<string>): Promise<void> {
    let spacesDirty = false;
    for (const c of changes) {
      touched.add(c.spaceId);
      if (c.op === "member" || c.op === "space" || c.op === "space_deleted") { spacesDirty = true; continue; }
      if (!c.itemId || pending.has(c.itemId)) continue; // local pending write wins until it is flushed
      if (c.op === "purge" || !c.item) await this.store.removeItem(c.itemId);
      else await this.store.putItem(c.item);
    }
    if (!spacesDirty) return;
    // Membership changed: reload spaces, snapshot newly visible ones, drop revoked ones.
    const known = new Set((await this.store.getMeta<string[]>("spaces")) ?? []);
    const now = await this.vnas.spaces();
    for (const sp of now) {
      if (!known.has(sp.id)) {
        const { items } = await this.vnas.api.listItems(sp.id, { all: "1", deleted: "include" });
        for (const it of items) await this.store.putItem(it);
      }
    }
    const ids = new Set(now.map((s) => s.id));
    for (const old of known) if (!ids.has(old)) await this.store.dropSpace(old);
    await this.store.setMeta("spaces", [...ids]);
  }

  /** Background loop + connectivity hooks. Mobile apps call sync() from their background task instead. */
  start(intervalMs = 30_000): void {
    this.timer = setInterval(() => void this.sync(), intervalMs);
    const g = globalThis as any;
    g.addEventListener?.("online", () => { this.online = true; void this.sync(); });
    g.addEventListener?.("offline", () => { this.online = false; this.status(); });
    void this.sync();
  }

  stop(): void { clearInterval(this.timer); }

  private status(): void {
    void this.store.outbox().then((o) => this.ev.onStatus?.({ online: this.online, pending: o.length, syncing: this.syncing }));
  }
}

/** In-memory store for tests and the agent; apps provide IndexedDB / SQLite stores with the same shape. */
export class MemoryStore implements LocalStore {
  meta = new Map<string, unknown>();
  items = new Map<string, RawItem>();
  ops: Op[] = [];
  async getMeta<T>(k: string) { return this.meta.get(k) as T | undefined; }
  async setMeta(k: string, v: unknown) { this.meta.set(k, v); }
  async putItem(i: RawItem) { this.items.set(i.id, i); }
  async getItem(id: string) { return this.items.get(id); }
  async removeItem(id: string) { this.items.delete(id); }
  async itemsInSpace(sid: string) { return [...this.items.values()].filter((i) => i.spaceId === sid); }
  async dropSpace(sid: string) { for (const [id, i] of this.items) if (i.spaceId === sid) this.items.delete(id); }
  async outbox() { return [...this.ops]; }
  async pushOp(op: Op) { this.ops.push(op); }
  async replaceOp(op: Op) { this.ops = this.ops.map((o) => (o.opId === op.opId ? op : o)); }
  async removeOp(id: string) { this.ops = this.ops.filter((o) => o.opId !== id); }
}
