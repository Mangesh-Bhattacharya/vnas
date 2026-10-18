/**
 * IndexedDB LocalStore for the web/desktop client. It holds exactly what the
 * server holds — ciphertext — plus the outbox of queued encrypted writes.
 */
import type { LocalStore, Op, RawItem } from "@vnas/core";

const req = <T>(r: IDBRequest<T>) => new Promise<T>((ok, fail) => { r.onsuccess = () => ok(r.result); r.onerror = () => fail(r.error); });

export async function openDb(name: string): Promise<IDBDatabase> {
  const r = indexedDB.open(name, 1);
  r.onupgradeneeded = () => {
    const db = r.result;
    db.createObjectStore("meta");
    db.createObjectStore("items", { keyPath: "id" }).createIndex("space", "spaceId");
    db.createObjectStore("outbox", { keyPath: "seq", autoIncrement: true }).createIndex("opId", "op.opId", { unique: true });
  };
  return req(r);
}

export class IdbStore implements LocalStore {
  constructor(private db: IDBDatabase) {}
  private tx(store: string, mode: IDBTransactionMode = "readonly") { return this.db.transaction(store, mode).objectStore(store); }

  getMeta<T>(k: string) { return req(this.tx("meta").get(k)) as Promise<T | undefined>; }
  async setMeta(k: string, v: unknown) { await req(this.tx("meta", "readwrite").put(v, k)); }
  async putItem(i: RawItem) { await req(this.tx("items", "readwrite").put(i)); }
  getItem(id: string) { return req(this.tx("items").get(id)) as Promise<RawItem | undefined>; }
  async removeItem(id: string) { await req(this.tx("items", "readwrite").delete(id)); }
  itemsInSpace(sid: string) { return req(this.tx("items").index("space").getAll(sid)) as Promise<RawItem[]>; }
  async dropSpace(sid: string) {
    const s = this.tx("items", "readwrite");
    for (const k of await req(s.index("space").getAllKeys(sid))) s.delete(k);
  }
  async outbox() { return ((await req(this.tx("outbox").getAll())) as { op: Op }[]).map((r) => r.op); }
  async pushOp(op: Op) { await req(this.tx("outbox", "readwrite").add({ op })); }
  async replaceOp(op: Op) {
    const s = this.tx("outbox", "readwrite");
    const key = await req(s.index("opId").getKey(op.opId));
    if (key !== undefined) await req(s.put({ seq: key, op }));
  }
  async removeOp(opId: string) {
    const s = this.tx("outbox", "readwrite");
    const key = await req(s.index("opId").getKey(opId));
    if (key !== undefined) await req(s.delete(key));
  }
}

/** Device-level (not per-account) settings. */
export const deviceId = (): string => {
  let id = localStorage.getItem("vnas.deviceId");
  if (!id) {
    id = [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");
    localStorage.setItem("vnas.deviceId", id);
  }
  return id;
};
