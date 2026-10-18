import { Api, SyncEngine, Vnas, ready, type KeyBundle, type RawSpace, type Space } from "@vnas/core";
import { IdbStore, deviceId, openDb } from "./idb";
import { forgetUnlockKey, hasKeystore, loadUnlockKey, rememberUnlockKey } from "./platform";

export const serverUrl = (): string => localStorage.getItem("vnas.server") || location.origin;

export interface Status { online: boolean; pending: number; syncing: boolean }

export class Session {
  spaces: Space[] = [];
  status: Status = { online: navigator.onLine, pending: 0, syncing: false };
  private listeners = new Set<() => void>();
  readonly engine: SyncEngine;

  private constructor(readonly client: Vnas, readonly store: IdbStore) {
    this.engine = new SyncEngine(client, store, {
      onChange: () => void this.refreshSpaces().then(() => this.emit()),
      onStatus: (s) => { this.status = s; this.emit(); },
      onConflict: (_, note) => notify(note),
      onError: (_, e) => notify(`Change rejected: ${e.message}`),
    });
  }

  static async start(client: Vnas, remember = false): Promise<Session> {
    const store = new IdbStore(await openDb(`vnas-${client.userId}`));
    await store.setMeta("bundle", client.bundle);
    localStorage.setItem("vnas.lastUser", client.userId);
    if (remember && hasKeystore()) await rememberUnlockKey(client.userId, client.exportUnlockKey());
    else if (hasKeystore()) await forgetUnlockKey(client.userId);
    const s = new Session(client, store);
    await s.refreshSpaces();
    s.engine.start();
    return s;
  }

  /** Open the cached account with only the password — no network needed.
   * With no password, use the key remembered in the OS keystore (desktop app). */
  static async unlockOffline(password: string | null): Promise<Session | null> {
    const uid = localStorage.getItem("vnas.lastUser");
    if (!uid) return null;
    await ready();
    const store = new IdbStore(await openDb(`vnas-${uid}`));
    const bundle = await store.getMeta<KeyBundle>("bundle");
    if (!bundle) return null;
    let client: Vnas;
    if (password === null) {
      const key = await loadUnlockKey(uid);
      if (!key) return null;
      client = Vnas.unlockWithKey(new Api(serverUrl()), bundle, key);
    } else {
      client = Vnas.unlockOffline(new Api(serverUrl()), bundle, password);
    }
    const s = new Session(client, store);
    s.spaces = client.ingestSpaces((await store.getMeta<RawSpace[]>("rawSpaces")) ?? []);
    s.engine.start();
    return s;
  }

  async refreshSpaces() {
    try {
      this.spaces = await this.client.spaces();
      await this.store.setMeta("rawSpaces", this.client.lastRawSpaces);
    } catch {
      if (!this.spaces.length) this.spaces = this.client.ingestSpaces((await this.store.getMeta<RawSpace[]>("rawSpaces")) ?? []);
    }
  }

  space(kind: Space["kind"]) { return this.spaces.find((s) => s.kind === kind && s.ownerId === this.client.userId) ?? this.spaces.find((s) => s.kind === kind); }

  subscribe(fn: () => void): () => void { this.listeners.add(fn); return () => { this.listeners.delete(fn); }; }
  emit() { for (const f of this.listeners) f(); }

  lock() {
    this.engine.stop();
    this.client.lock();
  }
}

export async function connect(email: string, password: string, mfa: () => Promise<string>, remember = false): Promise<Session> {
  await ready();
  const api = new Api(serverUrl());
  const r = await Vnas.login(api, { email, password, device: { id: deviceId(), name: deviceName(), platform: platform() } });
  if (r.kind === "ok") return Session.start(r.client, remember);
  const code = await mfa();
  return Session.start(await r.verify(/^\d{6}$/.test(code) ? { code } : { recoveryCode: code }), remember);
}

export async function register(email: string, password: string, inviteCode?: string) {
  await ready();
  return Vnas.signup(new Api(serverUrl()), { email, password, inviteCode: inviteCode || undefined });
}

const platform = () => ((window as any).__TAURI_INTERNALS__ ? "desktop" : "web");
const deviceName = () => `${platform() === "desktop" ? "Desktop" : "Browser"} · ${navigator.userAgent.match(/(Firefox|Edg|Chrome|Safari)\/[\d.]+/)?.[0] ?? "unknown"}`;

let toast: ((m: string) => void) | undefined;
export const onNotify = (fn: (m: string) => void) => { toast = fn; };
export const notify = (m: string) => toast?.(m);
