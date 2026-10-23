import { useEffect, useReducer, useState } from "react";
import { onNotify, type Session } from "./session";
import { AuthScreen } from "./pages/Auth";
import { Drive } from "./pages/Drive";
import { Notes } from "./pages/Notes";
import { Vault } from "./pages/Vault";
import { Assistant } from "./pages/Assistant";
import { Settings } from "./pages/Settings";
import { Admin } from "./pages/Admin";
import { Directory } from "./pages/Directory";
import { SharedLink } from "./pages/SharedLink";
import { Intake } from "./pages/Intake";

type Tab = "drive" | "notes" | "vault" | "directory" | "assistant" | "settings" | "admin";
const TABS: { id: Tab; label: string; admin?: boolean }[] = [
  { id: "drive", label: "Drive" }, { id: "notes", label: "Notes" }, { id: "vault", label: "Passwords" },
  { id: "directory", label: "Directory" },
  { id: "assistant", label: "Assistant" }, { id: "settings", label: "Settings" }, { id: "admin", label: "Admin", admin: true },
];
const AUTO_LOCK_MS = 15 * 60 * 1000;

export function App() {
  const [session, setSession] = useState<Session | null>(null);
  const [tab, setTab] = useState<Tab>("drive");
  const [toast, setToast] = useState("");
  const [, rerender] = useReducer((x: number) => x + 1, 0);

  useEffect(() => onNotify((m) => { setToast(m); setTimeout(() => setToast(""), 6000); }), []);
  useEffect(() => session?.subscribe(rerender), [session]);

  // Auto-lock: wipe keys from memory after inactivity.
  useEffect(() => {
    if (!session) return;
    let t = setTimeout(lock, AUTO_LOCK_MS);
    const bump = () => { clearTimeout(t); t = setTimeout(lock, AUTO_LOCK_MS); };
    for (const e of ["pointerdown", "keydown"]) window.addEventListener(e, bump);
    return () => { clearTimeout(t); for (const e of ["pointerdown", "keydown"]) window.removeEventListener(e, bump); };
  });

  function lock() { session?.lock(); setSession(null); }

  if (location.pathname.startsWith("/s/")) return <SharedLink />;
  if (location.pathname.startsWith("/intake/")) return <Intake />;
  if (!session) return <AuthScreen onReady={setSession} />;

  const st = session.status;
  return (
    <div className="shell">
      <nav className="side">
        <div className="brand">vNAS</div>
        {TABS.filter((t) => !t.admin || session.client.role === "admin").map((t) => (
          <button key={t.id} className={tab === t.id ? "nav active" : "nav"} onClick={() => setTab(t.id)}>{t.label}</button>
        ))}
        <div className="grow" />
        <div className={`pill ${st.online ? "ok" : "warn"}`} title="Sync status">
          {st.online ? (st.syncing ? "Syncing…" : "Online") : "Offline"}{st.pending ? ` · ${st.pending} pending` : ""}
        </div>
        <button className="nav" onClick={lock}>Lock</button>
      </nav>
      <main className="main">
        {tab === "drive" && <Drive s={session} />}
        {tab === "notes" && <Notes s={session} />}
        {tab === "vault" && <Vault s={session} />}
        {tab === "directory" && <Directory s={session} />}
        {tab === "assistant" && <Assistant s={session} />}
        {tab === "settings" && <Settings s={session} onLock={lock} />}
        {tab === "admin" && <Admin s={session} />}
      </main>
      {toast && <div className="toast" role="status">{toast}</div>}
    </div>
  );
}
