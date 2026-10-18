import { Api, SyncEngine, Vnas, ready, type KeyBundle, type RawSpace, type Space } from "@vnas/core";
import { AppState } from "react-native";
import { openStore, type SqliteStore } from "./sqliteStore";
import { forgetUnlockKey, loadUnlockKey, prefs, saveUnlockKey } from "./secure";
import { enableBackgroundSync } from "./backgroundSync";

export interface MobileSession { client: Vnas; store: SqliteStore; engine: SyncEngine; spaces: Space[] }

let current: MobileSession | null = null;
export const activeEngine = () => current?.engine ?? null;
export const session = () => current;

async function deviceId(): Promise<string> {
  let id = await prefs.get("deviceId");
  if (!id) {
    id = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");
    await prefs.set("deviceId", id);
  }
  return id;
}

async function start(client: Vnas, onChange: () => void): Promise<MobileSession> {
  const store = await openStore(client.userId);
  if (client.bundle) await store.setMeta("bundle", client.bundle);
  await prefs.set("lastUser", client.userId);
  const engine = new SyncEngine(client, store, { onChange, onStatus: onChange });
  let spaces: Space[] = [];
  try { spaces = await client.spaces(); await store.setMeta("rawSpaces", client.lastRawSpaces); }
  catch { spaces = client.ingestSpaces((await store.getMeta<RawSpace[]>("rawSpaces")) ?? []); }
  current = { client, store, engine, spaces };
  engine.start(60_000);
  await enableBackgroundSync();
  return current;
}

export async function signIn(server: string, email: string, password: string, mfa: () => Promise<string>, useBiometrics: boolean, onChange: () => void) {
  await ready();
  await prefs.set("server", server);
  const api = new Api(server);
  const r = await Vnas.login(api, { email, password, device: { id: await deviceId(), name: "Phone", platform: "mobile" } });
  const client = r.kind === "ok" ? r.client : await r.verify({ code: await mfa() });
  if (useBiometrics) await saveUnlockKey(client.userId, client.exportUnlockKey());
  return start(client, onChange);
}

/** Face ID / fingerprint unlock — works offline. */
export async function biometricUnlock(onChange: () => void): Promise<MobileSession | null> {
  await ready();
  const uid = await prefs.get("lastUser");
  if (!uid) return null;
  const store = await openStore(uid);
  const bundle = await store.getMeta<KeyBundle>("bundle");
  const key = bundle ? await loadUnlockKey(uid) : null; // OS shows the biometric prompt here
  if (!bundle || !key) return null;
  return start(Vnas.unlockWithKey(new Api((await prefs.get("server")) ?? ""), bundle, key), onChange);
}

export async function lock(forget = false) {
  if (!current) return;
  current.engine.stop();
  if (forget) await forgetUnlockKey(current.client.userId);
  current.client.lock();
  current = null;
}

// Lock when the app goes to the background (keys leave memory; the outbox keeps pending work).
AppState.addEventListener("change", (s) => { if (s === "background") void lock(); });
