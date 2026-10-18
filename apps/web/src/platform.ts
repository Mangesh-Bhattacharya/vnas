/**
 * Platform bridges. In the Tauri desktop shell the unlock key can live in the
 * OS keystore; in a plain browser there is no safe equivalent, so the user
 * types the password (or uses offline unlock from the encrypted cache).
 */
import { fromB64, toB64 } from "@vnas/core";

const tauri = () => (window as any).__TAURI_INTERNALS__ as { invoke: (cmd: string, args?: object) => Promise<any> } | undefined;

export const hasKeystore = () => !!tauri();

export async function rememberUnlockKey(userId: string, key: Uint8Array): Promise<void> {
  await tauri()?.invoke("keystore_save", { userId, keyB64: toB64(key) });
  key.fill(0);
}

export async function loadUnlockKey(userId: string): Promise<Uint8Array | null> {
  const b64 = await tauri()?.invoke("keystore_load", { userId });
  return b64 ? fromB64(b64) : null;
}

export async function forgetUnlockKey(userId: string): Promise<void> {
  await tauri()?.invoke("keystore_forget", { userId });
}
