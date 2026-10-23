package content

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/vnas/vnas/server/internal/auth"
	"github.com/vnas/vnas/server/internal/db"
	"github.com/vnas/vnas/server/internal/httpx"
	"github.com/vnas/vnas/server/internal/storage"
)

// Intake links let an anonymous submitter (no vNAS account) deposit a
// structured record and/or documents into a space, without the server ever
// seeing plaintext. The submitter's client has no space key, so it seals the
// item key to the link's own X25519 keypair (crypto_box_seal) instead of the
// usual symmetric AEAD under the space key. The owner's client later unwraps
// wrapped_intake_key (itself wrapped under the space key, like an item key)
// to recover the intake private key, then opens the sealed item key.
//
// Links only target "drive" or "records" spaces (never "vault"/"notes"),
// which sidesteps any ambiguity about what kind of item a submission
// creates: a "records" space gets one record item; a "drive" space gets a
// folder plus its file items. "secret"/"folder"-as-top-level-on-drive are
// never reachable from this code path.
//
// Submissions land directly in items/item_versions/chunks like any other
// write (wrap_scheme='intake', intake_status='pending', ai_indexable=0) so
// they get sync, trash/purge and chunk-GC for free; the owner's normal item
// listing hides them until explicitly queried (see listItems's ?intake=).

func (s *Service) createIntakeLink(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	a, err := s.spaceAccess(r.Context(), p, chi.URLParam(r, "sid"))
	if err == nil {
		err = a.requireWrite(p)
	}
	if err == nil && !p.CanCreateSpaces() {
		err = httpx.ErrForbidden
	}
	if err == nil && a.SpaceKind != "drive" && a.SpaceKind != "records" {
		err = httpx.Err(400, "bad_space", "intake links are only for drive and records spaces")
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var req struct {
		ParentID           string          `json:"parentId"`
		PublicKey          httpx.Bytes     `json:"publicKey"`
		WrappedIntakeKey   httpx.Bytes     `json:"wrappedIntakeKey"`
		KeyEpoch           int64           `json:"keyEpoch"`
		FormSchema         json.RawMessage `json:"formSchema"`
		ExpiresAt          int64           `json:"expiresAt"`
		MaxSubmissions     int64           `json:"maxSubmissions"`
		MaxSubmissionBytes int64           `json:"maxSubmissionBytes"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	now := time.Now()
	if !httpx.ValidID(req.ParentID) || len(req.PublicKey) != 32 || len(req.WrappedIntakeKey) == 0 || len(req.FormSchema) == 0 ||
		req.ExpiresAt <= now.Unix() || req.ExpiresAt > now.Add(s.cfg.IntakeMaxTTL).Unix() || req.MaxSubmissions < 0 || req.MaxSubmissionBytes <= 0 {
		httpx.Fail(w, r, httpx.Err(400, "bad_intake_link", "invalid link parameters"))
		return
	}
	if req.MaxSubmissionBytes > s.cfg.IntakeMaxSubmissionBytesCeiling {
		req.MaxSubmissionBytes = s.cfg.IntakeMaxSubmissionBytesCeiling
	}
	raw := make([]byte, 32)
	rand.Read(raw)
	token := base64.RawURLEncoding.EncodeToString(raw)
	lidBytes := make([]byte, 16)
	rand.Read(lidBytes)
	linkID := hex.EncodeToString(lidBytes)
	err = db.Tx(r.Context(), s.db, func(tx *sql.Tx) error {
		if err := checkParent(tx, a.SpaceID, &req.ParentID, ""); err != nil {
			return httpx.Err(400, "bad_parent", "parent must be a live folder in this space")
		}
		_, err := tx.Exec(`INSERT INTO intake_links(id, token_hash, space_id, parent_id, created_by, public_key, wrapped_intake_key, key_epoch, form_schema, max_submissions, max_submission_bytes, expires_at, created_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			linkID, tokenHash(token), a.SpaceID, req.ParentID, p.UserID, []byte(req.PublicKey), []byte(req.WrappedIntakeKey), req.KeyEpoch,
			string(req.FormSchema), req.MaxSubmissions, req.MaxSubmissionBytes, req.ExpiresAt, now.Unix())
		return err
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "intake.link.create", linkID, map[string]any{"space": a.SpaceID})
	httpx.JSON(w, 201, map[string]any{"id": linkID, "token": token, "url": s.cfg.PublicURL + "/intake/" + token})
}

func (s *Service) listIntakeLinks(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	a, err := s.spaceAccess(r.Context(), p, chi.URLParam(r, "sid"))
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	rows, err := s.db.QueryContext(r.Context(), `SELECT id, parent_id, created_by, public_key, wrapped_intake_key, key_epoch, form_schema,
		max_submissions, submissions_count, max_submission_bytes, bytes_received, expires_at, revoked_at, created_at
		FROM intake_links WHERE space_id = ? ORDER BY created_at DESC`, a.SpaceID)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, parentID, createdBy, formSchema string
		var pubKey, wrappedKey []byte
		var keyEpoch, maxSub, subCount, maxBytes, bytesRecv, exp, created int64
		var revoked sql.NullInt64
		if err := rows.Scan(&id, &parentID, &createdBy, &pubKey, &wrappedKey, &keyEpoch, &formSchema,
			&maxSub, &subCount, &maxBytes, &bytesRecv, &exp, &revoked, &created); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		out = append(out, map[string]any{
			"id": id, "parentId": parentID, "createdBy": createdBy,
			"publicKey": httpx.Bytes(pubKey), "wrappedIntakeKey": httpx.Bytes(wrappedKey), "keyEpoch": keyEpoch,
			"formSchema": json.RawMessage(formSchema),
			"maxSubmissions": maxSub, "submissionsCount": subCount, "maxSubmissionBytes": maxBytes, "bytesReceived": bytesRecv,
			"expiresAt": exp, "revoked": revoked.Valid, "createdAt": created,
		})
	}
	httpx.JSON(w, 200, map[string]any{"links": out})
}

func (s *Service) revokeIntakeLink(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	lid := chi.URLParam(r, "lid")
	var spaceID string
	if err := s.db.QueryRowContext(r.Context(), `SELECT space_id FROM intake_links WHERE id = ?`, lid).Scan(&spaceID); err != nil {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	a, err := s.spaceAccess(r.Context(), p, spaceID)
	if err == nil {
		err = a.requireWrite(p)
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.db.ExecContext(r.Context(), `UPDATE intake_links SET revoked_at = ? WHERE id = ?`, time.Now().Unix(), lid)
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "intake.link.revoke", lid, nil)
	w.WriteHeader(204)
}

// rotateIntakeLinkKey is called by the owner's client as part of rotating a
// space key, so a removed member who once recovered an intake link's private
// key loses the ability to read submissions made after rotation (the link's
// own URL/token is unaffected; submitters always fetch the current public
// key live from GET /intake/{token}).
func (s *Service) rotateIntakeLinkKey(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	lid := chi.URLParam(r, "lid")
	var spaceID string
	if err := s.db.QueryRowContext(r.Context(), `SELECT space_id FROM intake_links WHERE id = ?`, lid).Scan(&spaceID); err != nil {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	a, err := s.spaceAccess(r.Context(), p, spaceID)
	if err == nil {
		err = a.requireWrite(p)
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var req struct {
		PublicKey        httpx.Bytes `json:"publicKey"`
		WrappedIntakeKey httpx.Bytes `json:"wrappedIntakeKey"`
		KeyEpoch         int64       `json:"keyEpoch"`
	}
	if err := httpx.Decode(r, &req); err != nil || len(req.PublicKey) != 32 || len(req.WrappedIntakeKey) == 0 {
		httpx.Fail(w, r, httpx.ErrBadRequest)
		return
	}
	if _, err := s.db.ExecContext(r.Context(), `UPDATE intake_links SET public_key = ?, wrapped_intake_key = ?, key_epoch = ? WHERE id = ?`,
		[]byte(req.PublicKey), []byte(req.WrappedIntakeKey), req.KeyEpoch, lid); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "intake.link.rotate_key", lid, nil)
	w.WriteHeader(204)
}

// promoteIntakeItem re-wraps a pending intake item's key under the space's
// current epoch and flips it to a normal item. Rejecting a submission needs
// no dedicated endpoint: the owner's client just trashes it via the existing
// DELETE /items/{id} (and may purge immediately, or let retention do it).
func (s *Service) promoteIntakeItem(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	id := chi.URLParam(r, "id")
	a, err := s.itemAccess(r.Context(), p, id)
	if err == nil {
		err = a.requireWrite(p)
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var req struct {
		BaseRevision   int64       `json:"baseRevision"`
		WrappedItemKey httpx.Bytes `json:"wrappedItemKey"`
		KeyEpoch       int64       `json:"keyEpoch"`
		AiIndexable    bool        `json:"aiIndexable"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if len(req.WrappedItemKey) == 0 {
		httpx.Fail(w, r, httpx.Err(400, "bad_item", "wrappedItemKey required to promote"))
		return
	}
	var it *Item
	err = db.Tx(r.Context(), s.db, func(tx *sql.Tx) error {
		cur, err := loadItem(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if cur.Revision != req.BaseRevision {
			return conflict(cur)
		}
		if cur.WrapScheme != "intake" || cur.IntakeStatus != "pending" {
			return httpx.Err(409, "not_pending", "item is not a pending intake submission")
		}
		rev, err := bump(tx, a.SpaceID, id, "upsert")
		if err != nil {
			return err
		}
		ai := 0
		if req.AiIndexable {
			ai = 1
		}
		if _, err := tx.Exec(`UPDATE items SET wrap_scheme = 'space', intake_status = 'accepted', wrapped_item_key = ?, key_epoch = ?, ai_indexable = ?, revision = ?, updated_at = ?, updated_by = ? WHERE id = ?`,
			[]byte(req.WrappedItemKey), req.KeyEpoch, ai, rev, time.Now().Unix(), p.UserID, id); err != nil {
			return err
		}
		it, err = loadItem(r.Context(), tx, id)
		return err
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "intake.promote", id, map[string]any{"aiIndexable": req.AiIndexable})
	httpx.JSON(w, 200, it)
}

// ---- public, unauthenticated surface ----

type intakeLinkRow struct {
	id, spaceID, spaceKind, parentID, createdBy string
	publicKey, wrappedIntakeKey                  []byte
	keyEpoch                                     int64
	formSchema                                   string
	maxSubmissions, submissionsCount             int64
	maxSubmissionBytes, bytesReceived            int64
	expiresAt                                    int64
}

// resolveIntakeLink mirrors resolveLink's pattern: a single query collapses
// not-found/revoked/expired/exhausted into one 404 so probing can't tell
// them apart.
func (s *Service) resolveIntakeLink(r *http.Request) (*intakeLinkRow, error) {
	var l intakeLinkRow
	var revoked sql.NullInt64
	err := s.db.QueryRowContext(r.Context(), `
		SELECT l.id, l.space_id, sp.kind, l.parent_id, l.created_by, l.public_key, l.wrapped_intake_key, l.key_epoch,
		       l.form_schema, l.max_submissions, l.submissions_count, l.max_submission_bytes, l.bytes_received, l.expires_at, l.revoked_at
		FROM intake_links l JOIN spaces sp ON sp.id = l.space_id
		WHERE l.token_hash = ?`, tokenHash(chi.URLParam(r, "token"))).
		Scan(&l.id, &l.spaceID, &l.spaceKind, &l.parentID, &l.createdBy, &l.publicKey, &l.wrappedIntakeKey, &l.keyEpoch,
			&l.formSchema, &l.maxSubmissions, &l.submissionsCount, &l.maxSubmissionBytes, &l.bytesReceived, &l.expiresAt, &revoked)
	if errors.Is(err, sql.ErrNoRows) || revoked.Valid || l.expiresAt < time.Now().Unix() || (l.maxSubmissions > 0 && l.submissionsCount >= l.maxSubmissions) {
		return nil, httpx.Err(404, "intake_gone", "link expired, revoked, or exhausted")
	}
	if err != nil {
		return nil, err
	}
	return &l, nil
}

func (s *Service) getIntakeConfig(w http.ResponseWriter, r *http.Request) {
	l, err := s.resolveIntakeLink(r)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{
		"spaceKind":          l.spaceKind,
		"publicKey":          httpx.Bytes(l.publicKey),
		"formSchema":         json.RawMessage(l.formSchema),
		"maxSubmissionBytes": l.maxSubmissionBytes,
		"maxFiles":           s.cfg.IntakeMaxFilesPerSubmission,
		"maxChunkBytes":      s.cfg.MaxChunkBytes,
		"expiresAt":          l.expiresAt,
	})
}

func (s *Service) intakeMissingChunks(w http.ResponseWriter, r *http.Request) {
	l, err := s.resolveIntakeLink(r)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if !s.intakeLinkRate.Allow("link:" + l.id) {
		httpx.Fail(w, r, httpx.ErrRateLimited)
		return
	}
	var req struct {
		IDs []string `json:"ids"`
	}
	if err := httpx.Decode(r, &req); err != nil || len(req.IDs) > 10000 {
		httpx.Fail(w, r, httpx.ErrBadRequest)
		return
	}
	missing := []string{}
	for _, id := range req.IDs {
		if !httpx.ValidChunkID(id) {
			httpx.Fail(w, r, httpx.ErrBadRequest)
			return
		}
		var n int
		if err := s.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM chunks WHERE space_id = ? AND id = ?`, l.spaceID, id).Scan(&n); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		if n == 0 {
			missing = append(missing, id)
		}
	}
	httpx.JSON(w, 200, map[string]any{"missing": missing})
}

func (s *Service) putIntakeChunk(w http.ResponseWriter, r *http.Request) {
	l, err := s.resolveIntakeLink(r)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if !s.intakeLinkRate.Allow("link:" + l.id) {
		httpx.Fail(w, r, httpx.ErrRateLimited)
		return
	}
	cid := chi.URLParam(r, "cid")
	key, err := storage.Key(l.spaceID, cid)
	if err != nil {
		httpx.Fail(w, r, httpx.ErrBadRequest)
		return
	}
	size := r.ContentLength
	if size <= 0 || size > s.cfg.MaxChunkBytes {
		httpx.Fail(w, r, httpx.Err(413, "chunk_size", "Content-Length required and must be ≤ max chunk size"))
		return
	}
	var exists int
	s.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM chunks WHERE space_id = ? AND id = ?`, l.spaceID, cid).Scan(&exists)
	if exists > 0 {
		io.Copy(io.Discard, io.LimitReader(r.Body, size))
		w.WriteHeader(204) // idempotent: already stored
		return
	}
	var ownerID string
	if err := s.db.QueryRowContext(r.Context(), `SELECT owner_id FROM spaces WHERE id = ?`, l.spaceID).Scan(&ownerID); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := s.checkQuota(r, ownerID, size); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := s.blobs.Put(r.Context(), key, http.MaxBytesReader(w, r.Body, size), size); err != nil {
		httpx.Fail(w, r, httpx.Err(400, "upload_failed", "chunk upload incomplete; retry"))
		return
	}
	if _, err := s.db.ExecContext(r.Context(), `INSERT INTO chunks(space_id, id, size_bytes, created_at) VALUES (?,?,?,?) ON CONFLICT DO NOTHING`, l.spaceID, cid, size, time.Now().Unix()); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	w.WriteHeader(201)
}

type intakeSubmissionItem struct {
	ID             string      `json:"id"`
	EncMeta        httpx.Bytes `json:"encMeta"`
	WrappedItemKey httpx.Bytes `json:"wrappedItemKey"`
}

type intakeSubmissionRecord struct {
	intakeSubmissionItem
	EncPayload httpx.Bytes `json:"encPayload"`
}

type intakeSubmissionFile struct {
	intakeSubmissionItem
	EncManifest httpx.Bytes `json:"encManifest"`
	SizeBytes   int64       `json:"sizeBytes"`
	Chunks      []string    `json:"chunks"`
}

type submitIntakeReq struct {
	SubmissionID string                  `json:"submissionId"`
	Record       *intakeSubmissionRecord `json:"record,omitempty"`
	Folder       *intakeSubmissionItem   `json:"folder,omitempty"`
	Files        []intakeSubmissionFile  `json:"files,omitempty"`
}

// submitIntake atomically creates the submission's items (a single record
// for a "records" space, or a folder plus its files for a "drive" space),
// their file_versions/version_chunks, bumps the change feed, and increments
// the link's counters. Total size is validated against the link's cap here,
// at commit time, before any row is written; per-chunk uploads were already
// bounded by cfg.MaxChunkBytes and the per-IP/per-link rate limiters, and any
// chunks orphaned by a rejected submission are swept by the existing hourly
// chunk GC (server/internal/content/maintenance.go), same as any other
// unreferenced chunk — no bespoke cleanup needed.
func (s *Service) submitIntake(w http.ResponseWriter, r *http.Request) {
	l, err := s.resolveIntakeLink(r)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if !s.intakeLinkRate.Allow("link:" + l.id) {
		httpx.Fail(w, r, httpx.ErrRateLimited)
		return
	}
	var req submitIntakeReq
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if !httpx.ValidID(req.SubmissionID) {
		httpx.Fail(w, r, httpx.ErrBadRequest)
		return
	}

	switch l.spaceKind {
	case "records":
		if req.Record == nil || req.Folder != nil || len(req.Files) != 0 {
			httpx.Fail(w, r, httpx.Err(400, "bad_submission", "this link accepts a record, not files"))
			return
		}
	case "drive":
		if req.Folder == nil || req.Record != nil || len(req.Files) == 0 {
			httpx.Fail(w, r, httpx.Err(400, "bad_submission", "this link accepts a folder of files"))
			return
		}
		if len(req.Files) > s.cfg.IntakeMaxFilesPerSubmission {
			httpx.Fail(w, r, httpx.Err(400, "too_many_files", "exceeds the limit for one submission"))
			return
		}
	default:
		httpx.Fail(w, r, httpx.ErrNotFound) // unreachable: link creation already restricts space kind
		return
	}

	type newItem struct {
		id, kind       string
		parentID       *string
		encMeta        []byte
		wrappedItemKey []byte
		encPayload     []byte
		manifest       []byte
		sizeBytes      int64
		chunks         []string
	}
	var items []newItem
	total := int64(0)
	// submissionId is a client-chosen correlation label only (never persisted
	// as its own row), so it may legitimately equal one of the item ids below
	// — only the items must be mutually distinct.
	seen := map[string]bool{}
	checkID := func(id string) error {
		if !httpx.ValidID(id) || seen[id] {
			return httpx.Err(400, "bad_item", "invalid or duplicate item id")
		}
		seen[id] = true
		return nil
	}

	if req.Record != nil {
		if err := checkID(req.Record.ID); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		if len(req.Record.EncMeta) == 0 || len(req.Record.WrappedItemKey) == 0 || len(req.Record.EncPayload) == 0 ||
			int64(len(req.Record.EncPayload)) > s.cfg.MaxInlineBytes {
			httpx.Fail(w, r, httpx.Err(400, "bad_item", "invalid record"))
			return
		}
		total += int64(len(req.Record.EncPayload))
		items = append(items, newItem{id: req.Record.ID, kind: "record", parentID: &l.parentID,
			encMeta: req.Record.EncMeta, wrappedItemKey: req.Record.WrappedItemKey, encPayload: req.Record.EncPayload})
	}

	if req.Folder != nil {
		if err := checkID(req.Folder.ID); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		if len(req.Folder.EncMeta) == 0 || len(req.Folder.WrappedItemKey) == 0 {
			httpx.Fail(w, r, httpx.Err(400, "bad_item", "invalid folder"))
			return
		}
		items = append(items, newItem{id: req.Folder.ID, kind: "folder", parentID: &l.parentID,
			encMeta: req.Folder.EncMeta, wrappedItemKey: req.Folder.WrappedItemKey})
		folderID := req.Folder.ID
		for _, f := range req.Files {
			if err := checkID(f.ID); err != nil {
				httpx.Fail(w, r, err)
				return
			}
			if len(f.EncMeta) == 0 || len(f.WrappedItemKey) == 0 || len(f.EncManifest) == 0 || len(f.EncManifest) > 4<<20 ||
				f.SizeBytes < 0 || len(f.Chunks) == 0 || len(f.Chunks) > 1_000_000 {
				httpx.Fail(w, r, httpx.Err(400, "bad_item", "invalid file"))
				return
			}
			for _, c := range f.Chunks {
				if !httpx.ValidChunkID(c) {
					httpx.Fail(w, r, httpx.ErrBadRequest)
					return
				}
			}
			items = append(items, newItem{id: f.ID, kind: "file", parentID: &folderID,
				encMeta: f.EncMeta, wrappedItemKey: f.WrappedItemKey, manifest: f.EncManifest, sizeBytes: f.SizeBytes, chunks: f.Chunks})
			total += f.SizeBytes
		}
	}

	if total > l.maxSubmissionBytes {
		httpx.Fail(w, r, httpx.Err(413, "too_large", "submission exceeds this link's size limit"))
		return
	}

	now := time.Now().Unix()
	err = db.Tx(r.Context(), s.db, func(tx *sql.Tx) error {
		// The owner may have trashed/moved the link's target folder after creation.
		if err := checkParent(tx, l.spaceID, &l.parentID, ""); err != nil {
			return httpx.Err(410, "intake_target_gone", "the destination for this link no longer exists")
		}
		// Re-check the submission cap inside the transaction.
		var count, max int64
		if err := tx.QueryRow(`SELECT submissions_count, max_submissions FROM intake_links WHERE id = ?`, l.id).Scan(&count, &max); err != nil {
			return err
		}
		if max > 0 && count >= max {
			return httpx.Err(404, "intake_gone", "link expired, revoked, or exhausted")
		}
		for _, it := range items {
			rev, err := bump(tx, l.spaceID, it.id, "upsert")
			if err != nil {
				return err
			}
			_, err = tx.Exec(`INSERT INTO items(id, space_id, parent_id, kind, enc_meta, wrapped_item_key, key_epoch, enc_payload, size_bytes, revision, created_at, updated_at, updated_by, wrap_scheme, intake_status, intake_link_id, ai_indexable)
				VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?, 'intake', 'pending', ?, 0)`,
				it.id, l.spaceID, it.parentID, it.kind, it.encMeta, it.wrappedItemKey, l.keyEpoch, nilIfEmpty(it.encPayload), it.sizeBytes, rev, now, now, l.createdBy, l.id)
			if db.IsUniqueViolation(err) {
				return httpx.Err(409, "exists", "submission id already used")
			}
			if err != nil {
				return err
			}
			if it.kind == "file" {
				if _, err := tx.Exec(`INSERT INTO item_versions(item_id, version_no, enc_manifest, size_bytes, created_at, created_by) VALUES (?,1,?,?,?,?)`,
					it.id, it.manifest, it.sizeBytes, now, l.createdBy); err != nil {
					return err
				}
				for i, c := range it.chunks {
					var n int
					if err := tx.QueryRow(`SELECT COUNT(*) FROM chunks WHERE space_id = ? AND id = ?`, l.spaceID, c).Scan(&n); err != nil {
						return err
					}
					if n == 0 {
						return httpx.Err(409, "missing_chunks", "upload all chunks before submitting")
					}
					if _, err := tx.Exec(`INSERT INTO version_chunks(item_id, version_no, idx, space_id, chunk_id) VALUES (?,1,?,?,?)`, it.id, i, l.spaceID, c); err != nil {
						return err
					}
				}
				if _, err := tx.Exec(`UPDATE items SET current_version = 1 WHERE id = ?`, it.id); err != nil {
					return err
				}
			}
		}
		_, err = tx.Exec(`UPDATE intake_links SET submissions_count = submissions_count + 1, bytes_received = bytes_received + ? WHERE id = ?`, total, l.id)
		return err
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.audit.Record(r.Context(), "", "", "intake.submit", l.id, map[string]any{"submission": req.SubmissionID, "items": len(items), "bytes": total})
	httpx.JSON(w, 201, map[string]any{"submissionId": req.SubmissionID})
}
