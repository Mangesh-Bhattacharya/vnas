/**
 * Hardware-backed key storage. expo-secure-store maps to the iOS Keychain
 * (Secure Enclave-protected, ThisDeviceOnly) and Android Keystore (TEE /
 * StrongBox). With requireAuthentication the OS demands Face ID / fingerprint
 * before releasing the key, and invalidates it if biometrics change.
 */
import * as SecureStore from "expo-secure-store";
import * as LocalAuthentication from "expo-local-authentication";
import { fromB64, toB64 } from "@vnas/core";

const opts: SecureStore.SecureStoreOptions = {
  keychainAccessible: SecureStore.WHEN_PASSCODE_SET_THIS_DEVICE_ONLY, // never in iCloud/device backups
  requireAuthentication: true,
  authenticationPrompt: "Unlock vNAS",
};

export async function canUseBiometrics() {
  return (await LocalAuthentication.hasHardwareAsync()) && (await LocalAuthentication.isEnrolledAsync());
}

export async function saveUnlockKey(userId: string, key: Uint8Array) {
  await SecureStore.setItemAsync(`unlock_${userId}`, toB64(key), opts);
  key.fill(0);
}

export async function loadUnlockKey(userId: string): Promise<Uint8Array | null> {
  const v = await SecureStore.getItemAsync(`unlock_${userId}`, opts);
  return v ? fromB64(v) : null;
}

export async function forgetUnlockKey(userId: string) {
  await SecureStore.deleteItemAsync(`unlock_${userId}`, opts);
}

/** Non-secret device settings (server URL, last user, device id). */
export const prefs = {
  get: (k: string) => SecureStore.getItemAsync(`pref_${k}`),
  set: (k: string, v: string) => SecureStore.setItemAsync(`pref_${k}`, v),
};
