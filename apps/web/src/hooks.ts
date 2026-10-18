import { useEffect, useState } from "react";
import type { DecryptedItem, RawItem } from "@vnas/core";
import type { Session } from "./session";

/** Local-first listing: reads the encrypted cache and decrypts on render; re-runs on every sync change. */
export function useItems<P = unknown>(s: Session, spaceId: string | undefined, filter: (r: RawItem) => boolean): DecryptedItem<P>[] {
  const [items, setItems] = useState<DecryptedItem<P>[]>([]);
  useEffect(() => {
    if (!spaceId) return;
    let live = true;
    const load = async () => {
      const raw = (await s.store.itemsInSpace(spaceId)).filter(filter);
      const out: DecryptedItem<P>[] = [];
      for (const r of raw) {
        try { out.push(s.client.decrypt<P>(r)); } catch { /* key not yet available (e.g. just shared) */ }
      }
      out.sort((a, b) => (a.raw.kind === "folder" ? 0 : 1) - (b.raw.kind === "folder" ? 0 : 1) || a.meta.name.localeCompare(b.meta.name));
      if (live) setItems(out);
    };
    void load();
    const unsub = s.subscribe(() => void load());
    return () => { live = false; unsub(); };
  }, [s, spaceId, filter]);
  return items;
}

export const fmtBytes = (n: number) => (n < 1024 ? `${n} B` : n < 1 << 20 ? `${(n / 1024).toFixed(1)} KB` : n < 1 << 30 ? `${(n / (1 << 20)).toFixed(1)} MB` : `${(n / (1 << 30)).toFixed(2)} GB`);
export const fmtDate = (unix: number) => new Date(unix * 1000).toLocaleString();
