/**
 * Anonymous intake submission — used by a public page with no vNAS account
 * and no device identity (e.g. the web client's /intake/<token> page). The
 * owner side (createIntakeLink, ingestIntakeLink, promoteSubmission) lives on
 * the Vnas class in vnas.ts, since it needs the space key.
 *
 * The submitter seals every item key to the intake link's public key
 * (crypto_box_seal — no sender identity needed) instead of the usual
 * symmetric AEAD under a space key, which an anonymous visitor never has.
 * File manifests carry no signature (there is no device key to sign with);
 * downloadFile() already tolerates an unsigned manifest.
 */
import { type Api, type IntakeConfig } from "./api.js";
import { AAD, chunkId, fromB64, random, randomId, seal, sealJSON, sealToPublicKey, toB64 } from "./crypto.js";
import { CHUNK, pool, type ItemMeta, type RecordPayload } from "./vnas.js";

export const getIntakeConfig = (api: Api, token: string): Promise<IntakeConfig> => api.getIntakeConfig(token);

/** Submit a structured record through a "records"-kind intake link. */
export async function submitIntakeRecord(api: Api, token: string, publicKey: string, data: Record<string, unknown>): Promise<{ submissionId: string }> {
  const pk = fromB64(publicKey);
  const id = randomId();
  const ik = random(32);
  const meta: ItemMeta = { name: "Submission", mtime: Date.now() };
  const payload: RecordPayload = { data };
  return api.submitIntake(token, {
    submissionId: id,
    record: {
      id,
      encMeta: toB64(sealJSON(ik, meta, AAD.itemMeta(id))),
      wrappedItemKey: toB64(sealToPublicKey(ik, pk)),
      encPayload: toB64(sealJSON(ik, payload, AAD.itemPayload(id))),
    },
  });
}

/** Submit a folder of documents (plus an optional set of free-text fields,
 * sent as a small record so the owner's client can render it like any other
 * submission) through a "drive"-kind intake link. */
export async function submitIntakeFiles(
  api: Api, token: string, publicKey: string, folderName: string,
  files: { name: string; mime?: string; data: Uint8Array | Blob }[],
): Promise<{ submissionId: string }> {
  const pk = fromB64(publicKey);
  const folderId = randomId();
  const folderKey = random(32);
  const folderMeta: ItemMeta = { name: folderName, mtime: Date.now() };

  const fileEntries: unknown[] = [];
  const allChunks: { id: string; data: Uint8Array }[] = [];
  for (const f of files) {
    const fileId = randomId();
    const ik = random(32);
    const size = f.data instanceof Blob ? f.data.size : f.data.length;
    const meta: ItemMeta = { name: f.name, mime: f.mime || (f.data instanceof Blob ? f.data.type : "") || "application/octet-stream", size, mtime: Date.now() };
    const list: { id: string; size: number }[] = [];
    for (let off = 0; off < size || (size === 0 && off === 0); off += CHUNK) {
      const plain = f.data instanceof Blob ? new Uint8Array(await f.data.slice(off, off + CHUNK).arrayBuffer()) : f.data.subarray(off, off + CHUNK);
      const cid = chunkId(ik, plain);
      list.push({ id: cid, size: plain.length });
      if (!allChunks.some((c) => c.id === cid)) allChunks.push({ id: cid, data: seal(ik, plain, AAD.chunk(fileId, cid)) });
      if (size === 0) break;
    }
    const core = { v: 1, size, chunkSize: CHUNK, chunks: list, at: Date.now() }; // no signer: anonymous submitter has no device key
    fileEntries.push({
      id: fileId,
      encMeta: toB64(sealJSON(ik, meta, AAD.itemMeta(fileId))),
      wrappedItemKey: toB64(sealToPublicKey(ik, pk)),
      encManifest: toB64(sealJSON(ik, { m: core }, AAD.manifest(fileId, 1))),
      sizeBytes: size,
      chunks: list.map((c) => c.id),
    });
  }

  const { missing } = await api.intakeMissingChunks(token, allChunks.map((c) => c.id));
  const need = new Set(missing);
  await pool(allChunks.filter((c) => need.has(c.id)), 4, (c) => api.putIntakeChunk(token, c.id, c.data));

  return api.submitIntake(token, {
    submissionId: folderId,
    folder: { id: folderId, encMeta: toB64(sealJSON(folderKey, folderMeta, AAD.itemMeta(folderId))), wrappedItemKey: toB64(sealToPublicKey(folderKey, pk)) },
    files: fileEntries,
  });
}
