/** Thin typed HTTP client for the vnasd REST API (docs/API.md). Binary fields travel as base64. */

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public details?: any) {
    super(message);
  }
  get isConflict() { return this.status === 409 && this.code === "conflict"; }
  get isNetwork() { return this.status === 0; }
}

/** Raw item as the server stores it — every enc… / wrapped… field is ciphertext (base64). */
export interface RawItem {
  id: string;
  spaceId: string;
  parentId: string | null;
  kind: "folder" | "file" | "note" | "secret" | "record";
  encMeta: string;
  wrappedItemKey: string;
  keyEpoch: number;
  encPayload?: string;
  currentVersion: number;
  sizeBytes: number;
  revision: number;
  deletedAt: number | null;
  createdAt: number;
  updatedAt: number;
  updatedBy: string;
  updatedDevice?: string;
  wrapScheme: "space" | "intake";
  intakeStatus?: "pending" | "accepted" | "rejected";
  intakeLinkId?: string;
  aiIndexable: boolean;
}

/** An intake link as the owner's client sees it (includes the wrapped intake
 * private key, so only authenticated space members ever get this shape). */
export interface RawIntakeLink {
  id: string;
  parentId: string;
  createdBy: string;
  publicKey: string;
  wrappedIntakeKey: string;
  keyEpoch: number;
  formSchema: unknown;
  maxSubmissions: number;
  submissionsCount: number;
  maxSubmissionBytes: number;
  bytesReceived: number;
  expiresAt: number;
  revoked: boolean;
  createdAt: number;
}

/** The public config an anonymous submitter's client fetches before encrypting. */
export interface IntakeConfig {
  spaceKind: "drive" | "records";
  publicKey: string;
  formSchema: unknown;
  maxSubmissionBytes: number;
  maxFiles: number;
  maxChunkBytes: number;
  expiresAt: number;
}

export interface RawSpace {
  id: string;
  kind: "drive" | "vault" | "notes" | "records";
  ownerId: string;
  encMeta: string;
  keyEpoch: number;
  role: "owner" | "editor" | "viewer";
  wrappedSpaceKey: string;
  memberKeyEpoch: number;
  createdAt: number;
}

export interface Change {
  seq: number;
  spaceId: string;
  itemId?: string;
  op: "upsert" | "delete" | "restore" | "purge" | "member" | "space" | "space_deleted";
  item?: RawItem;
}

export interface Device {
  id: string;
  name: string;
  platform: string;
  publicSignKey?: string;
  isAgent?: boolean;
}

export class Api {
  token?: string;

  constructor(public baseUrl: string, private fetchImpl: typeof fetch = globalThis.fetch.bind(globalThis)) {
    this.baseUrl = baseUrl.replace(/\/$/, "");
  }

  async request<T = any>(method: string, path: string, body?: unknown, opts: { token?: string; raw?: boolean } = {}): Promise<T> {
    const headers: Record<string, string> = {};
    const tok = opts.token ?? this.token;
    if (tok) headers.Authorization = `Bearer ${tok}`;
    let payload: BodyInit | undefined;
    if (body instanceof Uint8Array) {
      headers["Content-Type"] = "application/octet-stream";
      payload = body as unknown as BodyInit;
    } else if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      payload = JSON.stringify(body);
    }
    let res: Response;
    try {
      res = await this.fetchImpl(this.baseUrl + "/api/v1" + path, { method, headers, body: payload });
    } catch (e) {
      throw new ApiError(0, "network", (e as Error).message);
    }
    if (!res.ok) {
      let err: any = {};
      try { err = await res.json(); } catch { /* non-JSON error */ }
      throw new ApiError(res.status, err.code ?? "http_" + res.status, err.message ?? res.statusText, err.details);
    }
    if (opts.raw) return new Uint8Array(await res.arrayBuffer()) as T;
    const text = await res.text();
    return (text ? JSON.parse(text) : undefined) as T;
  }

  // auth
  prelogin = (email: string) => this.request<{ kdf: any }>("POST", "/auth/prelogin", { email });
  signup = (body: unknown) => this.request<{ userId: string; role: string }>("POST", "/auth/signup", body);
  login = (body: unknown) => this.request<any>("POST", "/auth/login", body);
  mfaVerify = (mfaToken: string, body: { code?: string; recoveryCode?: string }) => this.request<any>("POST", "/auth/mfa/verify", body, { token: mfaToken });
  logout = () => this.request("POST", "/auth/logout");
  me = () => this.request<any>("GET", "/me");
  devices = () => this.request<{ devices: any[] }>("GET", "/me/devices");
  revokeDevice = (id: string) => this.request("DELETE", `/me/devices/${id}`);
  totpSetup = () => this.request<{ secret: string; otpauthUrl: string }>("POST", "/auth/mfa/totp/setup");
  totpEnable = (code: string) => this.request<{ recoveryCodes: string[] }>("POST", "/auth/mfa/totp/enable", { code });
  lookupUser = (email: string) => this.request<{ id: string; publicBoxKey: string; publicSignKey: string }>("GET", `/users/lookup?email=${encodeURIComponent(email)}`);

  // spaces
  spaces = () => this.request<{ spaces: RawSpace[] }>("GET", "/spaces");
  createSpace = (b: { id: string; kind: string; encMeta: string; wrappedSpaceKey: string }) => this.request("POST", "/spaces", b);
  members = (sid: string) => this.request<{ members: any[] }>("GET", `/spaces/${sid}/members`);
  putMember = (sid: string, uid: string, b: { role: string; wrappedSpaceKey: string; keyEpoch: number }) => this.request("PUT", `/spaces/${sid}/members/${uid}`, b);
  removeMember = (sid: string, uid: string) => this.request("DELETE", `/spaces/${sid}/members/${uid}`);
  rotateSpace = (sid: string, b: { newEpoch: number; members: { userId: string; wrappedSpaceKey: string }[] }) => this.request("POST", `/spaces/${sid}/rotate`, b);

  // items
  listItems = (sid: string, q: Record<string, string> = {}) => this.request<{ items: RawItem[] }>("GET", `/spaces/${sid}/items?${new URLSearchParams(q)}`);
  createItem = (sid: string, b: unknown) => this.request<RawItem>("POST", `/spaces/${sid}/items`, b);
  getItem = (id: string) => this.request<RawItem>("GET", `/items/${id}`);
  updateItem = (id: string, b: unknown) => this.request<RawItem>("PUT", `/items/${id}`, b);
  deleteItem = (id: string, baseRevision: number, purge = false) => this.request("DELETE", `/items/${id}?baseRevision=${baseRevision}${purge ? "&purge=1" : ""}`);
  restoreItem = (id: string) => this.request<RawItem>("POST", `/items/${id}/restore`);

  // files
  versions = (id: string) => this.request<{ versions: any[] }>("GET", `/items/${id}/versions`);
  version = (id: string, n: number) => this.request<{ versionNo: number; encManifest: string; chunks: string[]; sizeBytes: number }>("GET", `/items/${id}/versions/${n}`);
  commitVersion = (id: string, b: unknown) => this.request<RawItem>("POST", `/items/${id}/versions`, b);
  missingChunks = (sid: string, ids: string[]) => this.request<{ missing: string[] }>("POST", `/spaces/${sid}/chunks/missing`, { ids });
  putChunk = (sid: string, cid: string, data: Uint8Array) => this.request("PUT", `/spaces/${sid}/chunks/${cid}`, data);
  getChunk = (sid: string, cid: string) => this.request<Uint8Array>("GET", `/spaces/${sid}/chunks/${cid}`, undefined, { raw: true });

  // sync & sharing
  changes = (since: number, limit = 500) => this.request<{ cursor: number; hasMore: boolean; changes: Change[] }>("GET", `/sync/changes?since=${since}&limit=${limit}`);
  createLink = (id: string, b: { encBundle: string; expiresAt: number; maxDownloads?: number }) => this.request<{ id: string; token: string; url: string }>("POST", `/items/${id}/links`, b);
  openLink = (token: string) => this.request<any>("GET", `/public/links/${token}`);
  linkChunk = (token: string, cid: string) => this.request<Uint8Array>("GET", `/public/links/${token}/chunks/${cid}`, undefined, { raw: true });

  // intake links — management (authenticated space member)
  createIntakeLink = (sid: string, b: {
    parentId: string; publicKey: string; wrappedIntakeKey: string; keyEpoch: number; formSchema: unknown;
    expiresAt: number; maxSubmissions?: number; maxSubmissionBytes: number;
  }) => this.request<{ id: string; token: string; url: string }>("POST", `/spaces/${sid}/intake-links`, b);
  listIntakeLinks = (sid: string) => this.request<{ links: RawIntakeLink[] }>("GET", `/spaces/${sid}/intake-links`);
  revokeIntakeLink = (lid: string) => this.request("POST", `/intake-links/${lid}/revoke`);
  rotateIntakeLinkKey = (lid: string, b: { publicKey: string; wrappedIntakeKey: string; keyEpoch: number }) => this.request("POST", `/intake-links/${lid}/rotate-key`, b);
  promoteIntakeItem = (id: string, b: { baseRevision: number; wrappedItemKey: string; keyEpoch: number; aiIndexable: boolean }) => this.request<RawItem>("POST", `/items/${id}/promote-intake`, b);

  // intake links — anonymous submission (no token ever set on these calls)
  getIntakeConfig = (token: string) => this.request<IntakeConfig>("GET", `/intake/${token}`);
  intakeMissingChunks = (token: string, ids: string[]) => this.request<{ missing: string[] }>("POST", `/intake/${token}/chunks/missing`, { ids });
  putIntakeChunk = (token: string, cid: string, data: Uint8Array) => this.request("PUT", `/intake/${token}/chunks/${cid}`, data);
  submitIntake = (token: string, b: unknown) => this.request<{ submissionId: string }>("POST", `/intake/${token}/submissions`, b);
}
