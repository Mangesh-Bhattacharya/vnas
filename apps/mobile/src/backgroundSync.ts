/**
 * Background sync. iOS/Android decide when this runs (typically every 15+ minutes,
 * more often on Wi-Fi/charging). It only flushes/pulls while the app holds
 * unlocked keys in memory; when locked, ciphertext still waits safely in the outbox.
 */
import * as BackgroundFetch from "expo-background-fetch";
import * as TaskManager from "expo-task-manager";
import { activeEngine } from "./state";

const TASK = "vnas-sync";

TaskManager.defineTask(TASK, async () => {
  const engine = activeEngine();
  if (!engine) return BackgroundFetch.BackgroundFetchResult.NoData;
  try {
    await engine.sync();
    return BackgroundFetch.BackgroundFetchResult.NewData;
  } catch {
    return BackgroundFetch.BackgroundFetchResult.Failed;
  }
});

export async function enableBackgroundSync() {
  if (!(await TaskManager.isTaskRegisteredAsync(TASK))) {
    await BackgroundFetch.registerTaskAsync(TASK, { minimumInterval: 15 * 60, stopOnTerminate: false, startOnBoot: true });
  }
}
