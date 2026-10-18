import { useState } from "react";
import { Session, connect, register, serverUrl } from "../session";
import { hasKeystore } from "../platform";
import { Api, Vnas, ready } from "@vnas/core";

export function AuthScreen({ onReady }: { onReady: (s: Session) => void }) {
  const [mode, setMode] = useState<"login" | "signup" | "offline" | "recover">(localStorage.getItem("vnas.lastUser") && !navigator.onLine ? "offline" : "login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [invite, setInvite] = useState("");
  const [server, setServer] = useState(serverUrl());
  const [mfa, setMfa] = useState<{ resolve: (c: string) => void } | null>(null);
  const [code, setCode] = useState("");
  const [recovery, setRecovery] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [remember, setRemember] = useState(false);

  async function keystoreUnlock() {
    try {
      const s = await Session.unlockOffline(null);
      if (s) onReady(s); else setErr("No key remembered on this device.");
    } catch (x) { setErr((x as Error).message); }
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setErr(""); setBusy(true);
    try {
      if (server !== location.origin) localStorage.setItem("vnas.server", server); else localStorage.removeItem("vnas.server");
      if (mode === "signup") {
        if (password.length < 12) throw new Error("Use at least 12 characters — a passphrase of 4+ random words is ideal.");
        if (password !== confirm) throw new Error("Passwords do not match.");
        const r = await register(email, password, invite);
        setRecovery(r.recoveryKey);
      } else if (mode === "recover") {
        if (password.length < 12 || password !== confirm) throw new Error("New password must be 12+ characters and match.");
        await ready();
        await Vnas.recover(new Api(server), { email, recoveryKey: invite, newPassword: password, mfaCode: code || undefined });
        setErr(""); setMode("login"); setConfirm(""); setInvite("");
        alert("Password reset. Sign in with your new password. Other devices were signed out.");
      } else if (mode === "offline") {
        const s = await Session.unlockOffline(password);
        if (!s) throw new Error("No cached account on this device. Sign in online first.");
        onReady(s);
      } else {
        onReady(await connect(email, password, () => new Promise((resolve) => setMfa({ resolve })), remember));
      }
    } catch (x) {
      setErr((x as Error).message);
    } finally {
      setBusy(false); setMfa(null);
    }
  }

  if (recovery) {
    return (
      <div className="center card">
        <h1>Save your recovery key</h1>
        <p>Your data is end-to-end encrypted. <strong>Nobody — not even the server admin — can reset your password.</strong> If you forget it, this key is the only way back in. Print it or store it somewhere safe and offline.</p>
        <pre className="recovery">{recovery}</pre>
        <button onClick={() => { setRecovery(""); setMode("login"); }}>I have stored it safely</button>
      </div>
    );
  }

  return (
    <form className="center card" onSubmit={submit}>
      <h1>vNAS</h1>
      <div className="tabs">
        <button type="button" className={mode === "login" ? "active" : ""} onClick={() => setMode("login")}>Sign in</button>
        <button type="button" className={mode === "signup" ? "active" : ""} onClick={() => setMode("signup")}>Create account</button>
        {localStorage.getItem("vnas.lastUser") && <button type="button" className={mode === "offline" ? "active" : ""} onClick={() => setMode("offline")}>Unlock offline</button>}
      </div>
      {mode !== "offline" && <>
        <label>Server<input value={server} onChange={(e) => setServer(e.target.value)} /></label>
        <label>Email<input type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} /></label>
      </>}
      <label>{mode === "recover" ? "New password" : "Password"}<input type="password" autoComplete={mode === "signup" ? "new-password" : "current-password"} required={!(mode === "offline" && hasKeystore())} value={password} onChange={(e) => setPassword(e.target.value)} /></label>
      {mode === "recover" && <>
        <label>Recovery key<input autoComplete="off" required value={invite} onChange={(e) => setInvite(e.target.value)} /></label>
        <label>Confirm new password<input type="password" autoComplete="new-password" required value={confirm} onChange={(e) => setConfirm(e.target.value)} /></label>
        <label>Authenticator code (if two-factor is on)<input inputMode="numeric" value={code} onChange={(e) => setCode(e.target.value)} /></label>
      </>}
      {mode === "signup" && <>
        <label>Confirm password<input type="password" autoComplete="new-password" required value={confirm} onChange={(e) => setConfirm(e.target.value)} /></label>
        <label>Invite code (unless you are the first user)<input value={invite} onChange={(e) => setInvite(e.target.value)} /></label>
      </>}
      {mfa && (
        <div className="mfa">
          <label>Authenticator code or recovery code<input autoFocus inputMode="numeric" value={code} onChange={(e) => setCode(e.target.value)} /></label>
          <button type="button" onClick={() => mfa.resolve(code.trim())}>Verify</button>
        </div>
      )}
      {mode === "login" && hasKeystore() && (
        <label className="check"><input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} /> Remember on this device (OS keychain)</label>
      )}
      {mode === "offline" && hasKeystore() && <button type="button" onClick={keystoreUnlock}>Unlock with device keychain</button>}
      {err && <p className="error">{err}</p>}
      <button disabled={busy}>{busy ? "Working… (deriving keys)" : mode === "signup" ? "Create account" : mode === "offline" ? "Unlock" : mode === "recover" ? "Reset password" : "Sign in"}</button>
      {mode === "login" && <button type="button" className="link" onClick={() => setMode("recover")}>Forgot password? Use your recovery key</button>}
      <p className="muted small">Your password never leaves this device. It is stretched with Argon2id locally to unlock your keys.</p>
    </form>
  );
}
