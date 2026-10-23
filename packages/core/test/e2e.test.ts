/**
 * Full client ↔ server test. Runs only when VNAS_E2E_URL points at a fresh
 * vnasd (VNAS_SIGNUP_MODE=open), e.g.:
 *   VNAS_DATA_DIR=$(mktemp -d) VNAS_SIGNUP_MODE=open vnasd &
 *   VNAS_E2E_URL=http://127.0.0.1:8080 npm test -w packages/core
 */
import { beforeAll, describe, expect, it } from "vitest";
import {
  Api, MemoryStore, SyncEngine, Vnas, directoryData, directoryMeta, directoryPayload, getIntakeConfig, openShareLink, random, randomId, ready,
  submitIntakeFiles, submitIntakeRecord, type DirectoryEntryData, type NotePayload, type RecordPayload, type SecretPayload,
} from "../src/index.js";

import { randomBytes } from "node:crypto";

const URL_ = process.env.VNAS_E2E_URL;
const bulk = (n: number) => new Uint8Array(randomBytes(n)); // libsodium's RNG is slow for multi-MB test data
const same = (a: Uint8Array, b: Uint8Array) => Buffer.from(a).equals(Buffer.from(b)); // toEqual is very slow on MB arrays
const kdf = () => ({ alg: "argon2id" as const, salt: random(16), memKiB: 65536, iterations: 3, parallelism: 1 as const });

async function account(email: string) {
  const api = new Api(URL_!);
  const reg = await Vnas.signup(api, { email, password: "pw-" + email, kdf: kdf() });
  return { reg, device: (name: string) => login(email, name) };
}

async function login(email: string, name: string) {
  const r = await Vnas.login(new Api(URL_!), { email, password: "pw-" + email, device: { id: randomId(), name, platform: "test" } });
  if (r.kind !== "ok") throw new Error("unexpected MFA");
  return r.client;
}

describe.skipIf(!URL_)("e2e against vnasd", () => {
  beforeAll(ready);
  const tag = Date.now().toString(36);

  it("notes, vault, files, sharing, links, recovery", async () => {
    const alice = await account(`alice-${tag}@test`);
    const a = await alice.device("laptop");
    const spaces = await a.spaces();
    const drive = spaces.find((s) => s.kind === "drive")!, vault = spaces.find((s) => s.kind === "vault")!, notes = spaces.find((s) => s.kind === "notes")!;
    expect(drive.name).toBe("My Drive");

    // Notes CRUD
    const n = await a.create<NotePayload>(notes.id, "note", { name: "Ideas", tags: ["work"] }, { format: "markdown", body: "# hi" });
    const n2 = await a.update(n, { payload: { format: "markdown", body: "# hi there" } });
    expect((await a.list(notes.id)).find((x) => x.raw.id === n.raw.id)!.payload).toEqual({ format: "markdown", body: "# hi there" });
    await a.trash(n2);
    expect((await a.list(notes.id)).some((x) => x.raw.id === n.raw.id)).toBe(false);
    expect((await a.list(notes.id, null, { trash: true })).some((x) => x.raw.id === n.raw.id)).toBe(true);

    // Vault CRUD — server stores ciphertext only
    const secret = await a.create<SecretPayload>(vault.id, "secret", { name: "Bank", url: "https://bank.example" },
      { type: "login", fields: { username: { value: "alice", updatedAt: Date.now() }, password: { value: "s3cr3t-P@ss", updatedAt: Date.now(), concealed: true } } });
    const raw = await a.api.getItem(secret.raw.id);
    expect(JSON.stringify(raw)).not.toContain("s3cr3t");
    expect(JSON.stringify(raw)).not.toContain("Bank");

    // Files: two chunks, new version reuses unchanged chunk
    const data = bulk(5 * 1024 * 1024);
    const f = await a.uploadFile(drive.id, "photo.bin", data);
    expect(same(await a.downloadFile(f.raw), data)).toBe(true);
    data[data.length - 1]! ^= 0xff;
    const f2 = await a.uploadFile(drive.id, "photo.bin", data, { existing: f.raw });
    expect(f2.raw.currentVersion).toBe(2);
    expect(same(await a.downloadFile(f2.raw), data)).toBe(true);
    expect((await a.api.versions(f.raw.id)).versions).toHaveLength(2);

    // Share the drive with Bob as viewer
    const bobAcct = await account(`bob-${tag}@test`);
    const b = await bobAcct.device("phone");
    await a.share(drive.id, `bob-${tag}@test`, "viewer");
    const bSpaces = await b.spaces();
    expect(bSpaces.some((s) => s.id === drive.id && s.role === "viewer")).toBe(true);
    expect(same(await b.downloadFile(f2.raw), data)).toBe(true);

    // Unshare → key rotates; new content uses epoch 2 that Bob never received
    await a.unshare(drive.id, b.userId);
    await a.spaces();
    const after = await a.create(drive.id, "folder", { name: "after-revoke" });
    expect(after.raw.keyEpoch).toBe(2);
    expect(same(await a.downloadFile(f2.raw), data)).toBe(true); // old epoch still readable by members

    // E2EE link
    const small = await a.uploadFile(drive.id, "hello.txt", new TextEncoder().encode("hello link"));
    const link = await a.createLink(small.raw, 1);
    const opened = await openShareLink(new Api(URL_!), link);
    expect(new TextDecoder().decode(opened.data!)).toBe("hello link");

    // Recovery key resets the password; data stays readable
    await Vnas.recover(new Api(URL_!), { email: `alice-${tag}@test`, recoveryKey: alice.reg.recoveryKey, newPassword: "pw-new", kdf: kdf() });
    const r = await Vnas.login(new Api(URL_!), { email: `alice-${tag}@test`, password: "pw-new", device: { id: randomId(), name: "new", platform: "test" } });
    if (r.kind !== "ok") throw new Error("mfa");
    await r.client.spaces();
    expect(same(await r.client.downloadFile(f2.raw), data)).toBe(true);
  }, 60_000);

  it("offline edits on two devices: notes fork, vault fields merge", async () => {
    const acct = await account(`carol-${tag}@test`);
    const d1 = await acct.device("desktop"), d2 = await acct.device("mobile");
    const s1 = new MemoryStore(), s2 = new MemoryStore();
    const conflicts: string[] = [];
    const e1 = new SyncEngine(d1, s1), e2 = new SyncEngine(d2, s2, { onConflict: (_, note) => conflicts.push(note) });
    const notes = (await d1.spaces()).find((s) => s.kind === "notes")!;
    const vault = (await d1.spaces()).find((s) => s.kind === "vault")!;
    await d2.spaces();
    await e1.sync(); await e2.sync();

    await e1.enqueue(d1.prepareCreate(notes.id, "note", { name: "Shopping" }, { format: "markdown", body: "milk" }));
    const now = Date.now();
    await e1.enqueue(d1.prepareCreate(vault.id, "secret", { name: "Wifi" }, { type: "login", fields: { password: { value: "one", updatedAt: now }, ssid: { value: "home", updatedAt: now } } }));
    await e1.sync(); await e2.sync();
    const note2 = [...s2.items.values()].find((i) => i.kind === "note")!;
    const sec2 = [...s2.items.values()].find((i) => i.kind === "secret")!;
    expect(d2.decrypt<NotePayload>(note2).payload!.body).toBe("milk");

    // Both devices go offline and edit the same items.
    e1.online = false; e2.online = false;
    const note1 = [...s1.items.values()].find((i) => i.kind === "note")!;
    const sec1 = [...s1.items.values()].find((i) => i.kind === "secret")!;
    const p1 = d1.decrypt<SecretPayload>(sec1).payload!;
    const p2 = d2.decrypt<SecretPayload>(sec2).payload!;
    await s1.pushOp(d1.prepareUpdate(note1, { payload: { format: "markdown", body: "milk, eggs" } }));
    await s1.pushOp(d1.prepareUpdate(sec1, { payload: { ...p1, fields: { ...p1.fields, password: { value: "two", updatedAt: now + 1000 } } } }));
    await s2.pushOp(d2.prepareUpdate(note2, { payload: { format: "markdown", body: "milk, bread" } }));
    await s2.pushOp(d2.prepareUpdate(sec2, { payload: { ...p2, fields: { ...p2.fields, ssid: { value: "home-5g", updatedAt: now + 2000 } } } }));

    await e1.sync(); await e2.sync(); await e1.sync();
    const finalNotes = [...s1.items.values()].filter((i) => i.kind === "note" && !i.deletedAt).map((i) => d1.decrypt<NotePayload>(i).payload!.body).sort();
    expect(finalNotes).toEqual(["milk, bread", "milk, eggs"]); // nothing lost: conflict copy created
    const sec = d1.decrypt<SecretPayload>([...s1.items.values()].find((i) => i.kind === "secret")!).payload!;
    expect(sec.fields.password!.value).toBe("two");
    expect(sec.fields.ssid!.value).toBe("home-5g");
    expect(conflicts.length).toBe(2);
    expect(s1.ops.length + s2.ops.length).toBe(0);

    // Offline unlock: cached bundle + cached spaces + cached ciphertext, server unreachable.
    const offline = Vnas.unlockOffline(new Api("http://127.0.0.1:9"), d1.bundle!, `pw-carol-${tag}@test`);
    offline.ingestSpaces(d1.lastRawSpaces);
    const cachedNote = [...s1.items.values()].find((i) => i.kind === "note" && !i.deletedAt)!;
    expect(offline.decrypt<NotePayload>(cachedNote).payload!.body).toMatch(/^milk/);
    expect(() => Vnas.unlockOffline(new Api("http://127.0.0.1:9"), d1.bundle!, "wrong")).toThrow(/decryption failed/);
  }, 60_000);

  it("directory: roles and clients stored and read back as ciphertext-only records", async () => {
    const dana = await account(`dana-${tag}@test`);
    const a = await dana.device("laptop");
    const dir = await a.createSpace("records", "Directory");

    const people: DirectoryEntryData[] = [
      { role: "admin", firstName: "Priya", lastName: "Shah", phones: [{ label: "office", number: "+1 555 010 2000" }], email: "priya@org.example" },
      { role: "board", firstName: "Omar", lastName: "Haddad", phones: [] },
      { role: "technician_onsite", firstName: "Lee", lastName: "Park", phones: [{ label: "mobile", number: "+1 555 010 2100" }] },
      {
        role: "client", firstName: "Jordan", lastName: "Reyes", email: "jordan@acme.example", companySize: "50-200",
        phones: [{ label: "office", number: "+1 555 010 2200" }, { label: "mobile", number: "+1 555 010 2201" }],
        address: { type: "office", line1: "1 Industrial Way", city: "Springfield" },
      },
    ];
    for (const p of people) {
      const created = await a.create<RecordPayload>(dir.id, "record", directoryMeta(p), directoryPayload(p));
      expect(directoryData(created.payload)).toEqual(p);
    }

    const listed = await a.list(dir.id);
    expect(listed).toHaveLength(people.length);
    const client = listed.map((i) => directoryData(i.payload)).find((d) => d?.role === "client")!;
    expect(client.companySize).toBe("50-200");
    expect(client.phones).toHaveLength(2);
    expect(client.address?.city).toBe("Springfield");

    // The server only ever stores ciphertext — not even role names or emails.
    const raw = await a.api.getItem(listed[0]!.raw.id);
    expect(JSON.stringify(raw)).not.toMatch(/Priya|Shah|Reyes|acme\.example|50-200/);

    // Edit: promote the on-site technician to IT, and confirm the update round-trips.
    const tech = listed.find((i) => directoryData(i.payload)?.lastName === "Park")!;
    const updatedData: DirectoryEntryData = { ...directoryData(tech.payload)!, role: "it" };
    const updated = await a.update<RecordPayload>(tech, { meta: directoryMeta(updatedData), payload: directoryPayload(updatedData) });
    expect(directoryData(updated.payload)?.role).toBe("it");

    // Remove: trashing drops the entry from the normal listing.
    await a.trash(listed.find((i) => directoryData(i.payload)?.role === "board")!);
    expect((await a.list(dir.id)).some((i) => directoryData(i.payload)?.lastName === "Haddad")).toBe(false);
  }, 30_000);

  it("intake link: anonymous submission, owner decrypts and promotes; rotation reissues intake keys", async () => {
    const dan = await account(`dan-${tag}@test`);
    const a = await dan.device("laptop");
    const drive = (await a.spaces()).find((s) => s.kind === "drive")!;
    const recordsSpace = await a.createSpace("records", "Inspections");
    const anon = new Api(URL_!);

    // ---- a "records" link: a fire-alarm customer submits an inspection request ----
    const folder = await a.create(recordsSpace.id, "folder", { name: "Submissions" });
    const link = await a.createIntakeLink(recordsSpace.id, folder.raw.id, { fields: ["name", "email", "message"] }, { maxSubmissions: 5 });
    const cfg = await getIntakeConfig(anon, link.token);
    expect(cfg.spaceKind).toBe("records");

    const submitted = { name: "Acme Fire & Safety", email: "ops@acme.example", message: "Annual inspection report attached" };
    const { submissionId } = await submitIntakeRecord(anon, link.token, cfg.publicKey, submitted);

    // The owner's client must unwrap the intake link's key before it can read the submission.
    const { links } = await a.listIntakeLinks(recordsSpace.id);
    const linkRow = links.find((l) => l.id === link.id)!;
    a.ingestIntakeLink(recordsSpace.id, linkRow);

    const pending = await a.list(recordsSpace.id, folder.raw.id, { intake: "pending" });
    const sub = pending.find((x) => x.raw.id === submissionId)!;
    expect(sub.raw.wrapScheme).toBe("intake");
    expect(sub.raw.aiIndexable).toBe(false); // never auto-indexed by the AI assistant before a human reviews it
    expect((sub.payload as RecordPayload).data).toEqual(submitted);
    expect((await a.list(recordsSpace.id, folder.raw.id)).some((x) => x.raw.id === submissionId)).toBe(false); // hidden by default

    const promoted = await a.promoteSubmission(sub.raw, { aiIndexable: true });
    expect(promoted.raw.wrapScheme).toBe("space");
    expect(promoted.raw.aiIndexable).toBe(true);
    expect((await a.list(recordsSpace.id, folder.raw.id)).some((x) => x.raw.id === submissionId)).toBe(true); // visible once promoted

    // ---- a "drive" link: the same customer attaches a document ----
    const driveFolder = await a.create(drive.id, "folder", { name: "Dropbox" });
    const dlink = await a.createIntakeLink(drive.id, driveFolder.raw.id, { fields: ["name"] });
    const dcfg = await getIntakeConfig(anon, dlink.token);
    expect(dcfg.spaceKind).toBe("drive");
    const report = new TextEncoder().encode("inspection report contents");
    const { submissionId: folderSubId } = await submitIntakeFiles(anon, dlink.token, dcfg.publicKey, "Acme submission", [{ name: "report.txt", mime: "text/plain", data: report }]);

    const { links: dlinks } = await a.listIntakeLinks(drive.id);
    a.ingestIntakeLink(drive.id, dlinks.find((l) => l.id === dlink.id)!);
    const subFiles = await a.list(drive.id, folderSubId, { intake: "all" });
    expect(subFiles).toHaveLength(1);
    expect(same(await a.downloadFile(subFiles[0]!.raw), report)).toBe(true);

    // ---- rotating the space key reissues a fresh intake keypair, not just a re-wrap ----
    await a.rotateSpaceKey(recordsSpace.id);
    const { links: linksAfter } = await a.listIntakeLinks(recordsSpace.id);
    const rotated = linksAfter.find((l) => l.id === link.id)!;
    expect(rotated.publicKey).not.toBe(linkRow.publicKey);
    expect(rotated.keyEpoch).toBeGreaterThan(linkRow.keyEpoch);
    // The link's URL/token keeps working — submitters always fetch the live public key.
    const cfg2 = await getIntakeConfig(anon, link.token);
    expect(cfg2.publicKey).toBe(rotated.publicKey);
  }, 60_000);
});
