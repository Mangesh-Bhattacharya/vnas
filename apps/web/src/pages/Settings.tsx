import { useEffect, useState } from "react";
import { fingerprint } from "@vnas/core";
import { notify, type Session } from "../session";
import { fmtBytes, fmtDate } from "../hooks";

export function Settings({ s, onLock }: { s: Session; onLock: () => void }) {
  const [me, setMe] = useState<any>(null);
  const [devices, setDevices] = useState<any[]>([]);
  const [totp, setTotp] = useState<{ secret: string; otpauthUrl: string } | null>(null);
  const [code, setCode] = useState("");
  const [codes, setCodes] = useState<string[]>([]);
  const [pw, setPw] = useState({ cur: "", next: "", confirm: "" });

  const load = () => { void s.client.api.me().then(setMe); void s.client.api.devices().then((d) => setDevices(d.devices)); };
  useEffect(load, [s]);

  async function changePw(e: React.FormEvent) {
    e.preventDefault();
    if (pw.next.length < 12 || pw.next !== pw.confirm) return notify("New password must be 12+ characters and match.");
    try { await s.client.changePassword(pw.cur, pw.next, me.email); notify("Password changed. Other devices were signed out."); setPw({ cur: "", next: "", confirm: "" }); }
    catch (x) { notify((x as Error).message); }
  }

  const keys = s.client.publicKeys;
  return (
    <section className="settings">
      <h2>Account</h2>
      {me && <p>{me.email} · {me.role} · using {fmtBytes(me.usedBytes)}{me.quotaBytes ? ` of ${fmtBytes(me.quotaBytes)}` : ""}</p>}
      <p className="small">Your key fingerprint (compare with people you share sensitive vaults with): <code>{fingerprint(keys.boxPk, keys.signPk)}</code></p>

      <h2>Two-factor authentication</h2>
      {me?.mfaEnabled ? <p>✅ Authenticator app enabled.</p> : totp ? (
        <div className="card">
          <p>Add this to your authenticator app (Aegis, 2FAS, Google Authenticator, …):</p>
          <code className="wrap">{totp.secret}</code>
          <p className="small"><a href={totp.otpauthUrl}>otpauth link</a></p>
          <label>Enter the 6-digit code<input inputMode="numeric" value={code} onChange={(e) => setCode(e.target.value)} /></label>
          <button onClick={async () => { try { setCodes((await s.client.api.totpEnable(code)).recoveryCodes); setTotp(null); load(); } catch (x) { notify((x as Error).message); } }}>Enable</button>
        </div>
      ) : <button onClick={async () => setTotp(await s.client.api.totpSetup())}>Set up authenticator app</button>}
      {codes.length > 0 && <div className="card"><p><strong>MFA recovery codes</strong> — each works once. Store them with your recovery key.</p><pre>{codes.join("\n")}</pre></div>}
      <p className="small muted">Security keys / passkeys (WebAuthn) are planned for phase 2 — see docs/ROADMAP.md.</p>

      <h2>Change password</h2>
      <form className="card" onSubmit={changePw}>
        <label>Current<input type="password" autoComplete="current-password" value={pw.cur} onChange={(e) => setPw({ ...pw, cur: e.target.value })} /></label>
        <label>New<input type="password" autoComplete="new-password" value={pw.next} onChange={(e) => setPw({ ...pw, next: e.target.value })} /></label>
        <label>Confirm<input type="password" autoComplete="new-password" value={pw.confirm} onChange={(e) => setPw({ ...pw, confirm: e.target.value })} /></label>
        <button>Change password</button>
      </form>

      <h2>Devices</h2>
      <p className="small">Revoke a lost or stolen device immediately. Then rotate keys on shared spaces it could read.</p>
      <table className="list">
        <tbody>
          {devices.map((d) => (
            <tr key={d.id}>
              <td>{d.name}{d.current ? " (this device)" : ""}{d.isAgent ? " 🤖" : ""}</td>
              <td>{d.platform}</td>
              <td>{d.revokedAt ? "revoked" : `last seen ${fmtDate(d.lastSeenAt)}`}</td>
              <td>{!d.current && !d.revokedAt && <button className="danger" onClick={async () => { await s.client.api.revokeDevice(d.id); load(); }}>Revoke</button>}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <button onClick={onLock}>Lock now</button>
    </section>
  );
}
