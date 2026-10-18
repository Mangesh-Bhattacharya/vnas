/**
 * LocalStore on SQLite. Rows hold the same ciphertext as the server, so the
 * database file reveals only structure even if extracted from the device.
 * (Optional extra layer: build expo-sqlite with SQLCipher and key it from secure.ts.)
 */
import * as SQLite from "expo-sqlite";
import type { LocalStore, Op, RawItem } from "@vnas/core";

export async function openStore(userId: string): Promise<SqliteStore> {
  const db = await SQLite.openDatabaseAsync(`vnas-${userId}.db`);
  await db.execAsync(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS items (id TEXT PRIMARY KEY, space_id TEXT NOT NULL, json TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS items_space ON items(space_id);
    CREATE TABLE IF NOT EXISTS outbox (seq INTEGER PRIMARY KEY AUTOINCREMENT, op_id TEXT UNIQUE NOT NULL, json TEXT NOT NULL);
  `);
  return new SqliteStore(db);
}

// Ops may carry encrypted chunk bytes; serialize Uint8Array as base64 tagged objects.
const enc = (v: unknown) => JSON.stringify(v, (_, x) => (x instanceof Uint8Array ? { $b: Buffer.from(x).toString("base64") } : x));
const dec = <T>(s: string): T => JSON.parse(s, (_, x) => (x && typeof x === "object" && "$b" in x ? new Uint8Array(Buffer.from(x.$b, "base64")) : x));

export class SqliteStore implements LocalStore {
  constructor(private db: SQLite.SQLiteDatabase) {}
  async getMeta<T>(k: string) { const r = await this.db.getFirstAsync<{ v: string }>("SELECT v FROM meta WHERE k = ?", k); return r ? dec<T>(r.v) : undefined; }
  async setMeta(k: string, v: unknown) { await this.db.runAsync("INSERT OR REPLACE INTO meta(k, v) VALUES (?, ?)", k, enc(v)); }
  async putItem(i: RawItem) { await this.db.runAsync("INSERT OR REPLACE INTO items(id, space_id, json) VALUES (?, ?, ?)", i.id, i.spaceId, JSON.stringify(i)); }
  async getItem(id: string) { const r = await this.db.getFirstAsync<{ json: string }>("SELECT json FROM items WHERE id = ?", id); return r ? (JSON.parse(r.json) as RawItem) : undefined; }
  async removeItem(id: string) { await this.db.runAsync("DELETE FROM items WHERE id = ?", id); }
  async itemsInSpace(sid: string) { return (await this.db.getAllAsync<{ json: string }>("SELECT json FROM items WHERE space_id = ?", sid)).map((r) => JSON.parse(r.json) as RawItem); }
  async dropSpace(sid: string) { await this.db.runAsync("DELETE FROM items WHERE space_id = ?", sid); }
  async outbox() { return (await this.db.getAllAsync<{ json: string }>("SELECT json FROM outbox ORDER BY seq")).map((r) => dec<Op>(r.json)); }
  async pushOp(op: Op) { await this.db.runAsync("INSERT INTO outbox(op_id, json) VALUES (?, ?)", op.opId, enc(op)); }
  async replaceOp(op: Op) { await this.db.runAsync("UPDATE outbox SET json = ? WHERE op_id = ?", enc(op), op.opId); }
  async removeOp(opId: string) { await this.db.runAsync("DELETE FROM outbox WHERE op_id = ?", opId); }
}
