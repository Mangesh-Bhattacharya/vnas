import { useEffect, useState } from "react";
import { Api, openShareLink, ready, type ItemMeta } from "@vnas/core";

/** Public /s/<token>#<key> page: decrypts entirely in the browser. */
export function SharedLink() {
  const [state, setState] = useState<{ meta?: ItemMeta; data?: Uint8Array; payload?: any; err?: string }>({});
  useEffect(() => {
    void ready().then(() => openShareLink(new Api(location.origin), location.href)).then(setState, (e) => setState({ err: e.message }));
  }, []);

  if (state.err) return <div className="center card"><h1>Link unavailable</h1><p>{state.err}</p></div>;
  if (!state.meta) return <div className="center card">Decrypting…</div>;
  const save = () => {
    const url = URL.createObjectURL(new Blob([state.data!], { type: state.meta!.mime }));
    Object.assign(document.createElement("a"), { href: url, download: state.meta!.name }).click();
  };
  return (
    <div className="center card">
      <h1>{state.meta.name}</h1>
      {state.data && <button onClick={save}>Download ({state.data.length.toLocaleString()} bytes)</button>}
      {state.payload?.body && <pre className="wrap">{state.payload.body}</pre>}
      <p className="small muted">Decrypted in your browser. The server never saw the key.</p>
    </div>
  );
}
