package content

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/vnas/vnas/server/internal/audit"
	"github.com/vnas/vnas/server/internal/auth"
	"github.com/vnas/vnas/server/internal/config"
	"github.com/vnas/vnas/server/internal/db"
	"github.com/vnas/vnas/server/internal/httpx"
	"github.com/vnas/vnas/server/internal/storage"
)

type Service struct {
	db             *sql.DB
	cfg            *config.Config
	blobs          storage.BlobStore
	audit          *audit.Log
	publicRate     *httpx.Limiter
	intakeRate     *httpx.Limiter // per-IP, the intake public surface (write, not just read)
	intakeLinkRate *httpx.Limiter // per-link bucket, so one leaked link can't be hammered via IP rotation
	trusted        []*net.IPNet
}

func NewService(d *sql.DB, cfg *config.Config, b storage.BlobStore, a *audit.Log, trusted []*net.IPNet) *Service {
	return &Service{
		db: d, cfg: cfg, blobs: b, audit: a, trusted: trusted,
		publicRate:     httpx.NewLimiter(60, 30),
		intakeRate:     httpx.NewLimiter(cfg.IntakeRatePerMin, cfg.IntakeRatePerMin),
		intakeLinkRate: httpx.NewLimiter(cfg.IntakeLinkRatePerMin, cfg.IntakeLinkRatePerMin),
	}
}

func (s *Service) Routes(r chi.Router) {
	r.Get("/spaces", s.listSpaces)
	r.Post("/spaces", s.createSpace)
	r.Put("/spaces/{sid}", s.updateSpace)
	r.Delete("/spaces/{sid}", s.deleteSpace)
	r.Get("/spaces/{sid}/members", s.listMembers)
	r.Put("/spaces/{sid}/members/{uid}", s.putMember)
	r.Delete("/spaces/{sid}/members/{uid}", s.removeMember)
	r.Post("/spaces/{sid}/rotate", s.rotateSpaceKey)

	r.Get("/spaces/{sid}/items", s.listItems)
	r.Post("/spaces/{sid}/items", s.createItem)
	r.Get("/items/{id}", s.getItem)
	r.Put("/items/{id}", s.updateItem)
	r.Delete("/items/{id}", s.deleteItem)
	r.Post("/items/{id}/restore", s.restoreItem)

	r.Get("/items/{id}/versions", s.listVersions)
	r.Get("/items/{id}/versions/{n}", s.getVersion)
	r.Post("/items/{id}/versions", s.commitVersion)
	r.Post("/spaces/{sid}/chunks/missing", s.missingChunks)
	r.Put("/spaces/{sid}/chunks/{cid}", s.putChunk)
	r.Get("/spaces/{sid}/chunks/{cid}", s.getChunk)

	r.Get("/sync/changes", s.changes)

	r.Post("/items/{id}/links", s.createLink)
	r.Get("/items/{id}/links", s.listLinks)
	r.Delete("/links/{lid}", s.revokeLink)

	r.Post("/spaces/{sid}/intake-links", s.createIntakeLink)
	r.Get("/spaces/{sid}/intake-links", s.listIntakeLinks)
	r.Post("/intake-links/{lid}/revoke", s.revokeIntakeLink)
	r.Post("/intake-links/{lid}/rotate-key", s.rotateIntakeLinkKey)
	r.Post("/items/{id}/promote-intake", s.promoteIntakeItem)
}

// PublicRoutes serves share links; no session, strict per-IP rate limit.
func (s *Service) PublicRoutes(r chi.Router) {
	r.Use(httpx.RateLimit(s.publicRate, s.trusted))
	r.Get("/links/{token}", s.openLink)
	r.Get("/links/{token}/chunks/{cid}", s.linkChunk)
}

// IntakeRoutes serves anonymous intake-link submission; no session, its own
// stricter per-IP rate limit (this is a write surface, unlike PublicRoutes).
func (s *Service) IntakeRoutes(r chi.Router) {
	r.Use(httpx.RateLimit(s.intakeRate, s.trusted))
	r.Get("/{token}", s.getIntakeConfig)
	r.Post("/{token}/chunks/missing", s.intakeMissingChunks)
	r.Put("/{token}/chunks/{cid}", s.putIntakeChunk)
	r.Post("/{token}/submissions", s.submitIntake)
}

// ---- model ----

type Item struct {
	ID             string      `json:"id"`
	SpaceID        string      `json:"spaceId"`
	ParentID       *string     `json:"parentId"`
	Kind           string      `json:"kind"`
	EncMeta        httpx.Bytes `json:"encMeta"`
	WrappedItemKey httpx.Bytes `json:"wrappedItemKey"`
	KeyEpoch       int64       `json:"keyEpoch"`
	EncPayload     httpx.Bytes `json:"encPayload,omitempty"`
	CurrentVersion int64       `json:"currentVersion"`
	SizeBytes      int64       `json:"sizeBytes"`
	Revision       int64       `json:"revision"`
	DeletedAt      *int64      `json:"deletedAt"`
	CreatedAt      int64       `json:"createdAt"`
	UpdatedAt      int64       `json:"updatedAt"`
	UpdatedBy      string      `json:"updatedBy"`
	UpdatedDevice  string      `json:"updatedDevice,omitempty"`
	WrapScheme     string      `json:"wrapScheme"`
	IntakeStatus   string      `json:"intakeStatus,omitempty"`
	IntakeLinkID   string      `json:"intakeLinkId,omitempty"`
	AiIndexable    bool        `json:"aiIndexable"`
}

const itemCols = `id, space_id, parent_id, kind, enc_meta, wrapped_item_key, key_epoch, enc_payload, current_version, size_bytes, revision, deleted_at, created_at, updated_at, updated_by, COALESCE(updated_device,''), wrap_scheme, COALESCE(intake_status,''), COALESCE(intake_link_id,''), ai_indexable`

type scanner interface{ Scan(...any) error }

func scanItem(row scanner) (*Item, error) {
	var it Item
	var parent sql.NullString
	var deleted sql.NullInt64
	var payload []byte
	var ai int
	err := row.Scan(&it.ID, &it.SpaceID, &parent, &it.Kind, (*[]byte)(&it.EncMeta), (*[]byte)(&it.WrappedItemKey), &it.KeyEpoch, &payload,
		&it.CurrentVersion, &it.SizeBytes, &it.Revision, &deleted, &it.CreatedAt, &it.UpdatedAt, &it.UpdatedBy, &it.UpdatedDevice,
		&it.WrapScheme, &it.IntakeStatus, &it.IntakeLinkID, &ai)
	if err != nil {
		return nil, err
	}
	it.AiIndexable = ai != 0
	if parent.Valid {
		it.ParentID = &parent.String
	}
	if deleted.Valid {
		it.DeletedAt = &deleted.Int64
	}
	if payload != nil {
		it.EncPayload = payload
	}
	return &it, nil
}

func loadItem(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, id string) (*Item, error) {
	it, err := scanItem(q.QueryRowContext(ctx, `SELECT `+itemCols+` FROM items WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, httpx.ErrNotFound
	}
	return it, err
}

// bump appends to the change feed and returns the new revision.
func bump(tx *sql.Tx, spaceID, itemID, op string) (int64, error) {
	var item any
	if itemID != "" {
		item = itemID
	}
	res, err := tx.Exec(`INSERT INTO changes(space_id, item_id, op, at) VALUES (?,?,?,?)`, spaceID, item, op, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func conflict(cur *Item) error {
	e := httpx.Err(409, "conflict", "item changed since baseRevision")
	e.Extra = map[string]any{"current": cur}
	return e
}

// ---- items ----

func (s *Service) listItems(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	a, err := s.spaceAccess(r.Context(), p, chi.URLParam(r, "sid"))
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	q := r.URL.Query()
	where, args := `space_id = ?`, []any{a.SpaceID}
	if q.Get("all") != "1" { // all=1: full space snapshot for initial sync
		if parent := q.Get("parent"); parent != "" {
			where += ` AND parent_id = ?`
			args = append(args, parent)
		} else {
			where += ` AND parent_id IS NULL`
		}
	}
	switch q.Get("deleted") {
	case "only":
		where += ` AND deleted_at IS NOT NULL`
	case "include":
	default:
		where += ` AND deleted_at IS NULL`
	}
	if k := q.Get("kind"); k != "" {
		where += ` AND kind = ?`
		args = append(args, k)
	}
	switch q.Get("intake") {
	case "pending": // the owner's intake inbox view
		where += ` AND intake_status = 'pending'`
	case "all":
	default: // hide pending intake submissions from the normal file-browser tree
		where += ` AND (intake_status IS NULL OR intake_status != 'pending')`
	}
	// #nosec G202 -- where is built only from constant fragments; all values are bound parameters
	rows, err := s.db.QueryContext(r.Context(), `SELECT `+itemCols+` FROM items WHERE `+where+` ORDER BY created_at`, args...)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	items := []*Item{}
	for rows.Next() {
		it, err := scanItem(rows)
		if err != nil {
			httpx.Fail(w, r, err)
			return
		}
		items = append(items, it)
	}
	httpx.JSON(w, 200, map[string]any{"items": items})
}

func (s *Service) getItem(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	id := chi.URLParam(r, "id")
	if _, err := s.itemAccess(r.Context(), p, id); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	it, err := loadItem(r.Context(), s.db, id)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if it.Kind == "secret" {
		s.audit.Record(r.Context(), p.UserID, p.DeviceID, "vault.read", id, nil)
	}
	httpx.JSON(w, 200, it)
}

type createItemReq struct {
	ID             string      `json:"id"`
	ParentID       *string     `json:"parentId"`
	Kind           string      `json:"kind"`
	EncMeta        httpx.Bytes `json:"encMeta"`
	WrappedItemKey httpx.Bytes `json:"wrappedItemKey"`
	KeyEpoch       int64       `json:"keyEpoch"`
	EncPayload     httpx.Bytes `json:"encPayload,omitempty"`
}

func (s *Service) createItem(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	a, err := s.spaceAccess(r.Context(), p, chi.URLParam(r, "sid"))
	if err == nil {
		err = a.requireWrite(p)
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var req createItemReq
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if !httpx.ValidID(req.ID) || !allowedKinds[a.SpaceKind][req.Kind] || len(req.EncMeta) == 0 || len(req.WrappedItemKey) == 0 ||
		int64(len(req.EncPayload)) > s.cfg.MaxInlineBytes || (req.Kind == "file" || req.Kind == "folder") && req.EncPayload != nil {
		httpx.Fail(w, r, httpx.Err(400, "bad_item", "invalid id, kind for this space, or payload"))
		return
	}
	now := time.Now().Unix()
	var it *Item
	err = db.Tx(r.Context(), s.db, func(tx *sql.Tx) error {
		if err := checkParent(tx, a.SpaceID, req.ParentID, ""); err != nil {
			return err
		}
		rev, err := bump(tx, a.SpaceID, req.ID, "upsert")
		if err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO items(id, space_id, parent_id, kind, enc_meta, wrapped_item_key, key_epoch, enc_payload, size_bytes, revision, created_at, updated_at, updated_by, updated_device)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, req.ID, a.SpaceID, req.ParentID, req.Kind, []byte(req.EncMeta), []byte(req.WrappedItemKey), req.KeyEpoch,
			nilIfEmpty(req.EncPayload), len(req.EncPayload), rev, now, now, p.UserID, nullStr(p.DeviceID))
		if db.IsUniqueViolation(err) {
			// Idempotent replay from an offline outbox: same id already exists.
			return httpx.Err(409, "exists", "item id already exists")
		}
		if err != nil {
			return err
		}
		it, err = loadItem(r.Context(), tx, req.ID)
		return err
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "item.create", req.ID, map[string]any{"kind": req.Kind, "space": a.SpaceID})
	httpx.JSON(w, 201, it)
}

// checkParent ensures the parent is a live folder in the same space and that
// moving item `self` under it would not create a cycle.
func checkParent(tx *sql.Tx, spaceID string, parentID *string, self string) error {
	if parentID == nil {
		return nil
	}
	cur := *parentID
	for depth := 0; cur != ""; depth++ {
		if cur == self || depth > 256 {
			return httpx.Err(400, "bad_parent", "move would create a cycle")
		}
		var sp, kind string
		var next sql.NullString
		var deleted sql.NullInt64
		err := tx.QueryRow(`SELECT space_id, kind, parent_id, deleted_at FROM items WHERE id = ?`, cur).Scan(&sp, &kind, &next, &deleted)
		if err != nil || sp != spaceID || (depth == 0 && (kind != "folder" || deleted.Valid)) {
			return httpx.Err(400, "bad_parent", "parent must be a live folder in the same space")
		}
		cur = next.String
	}
	return nil
}

type updateItemReq struct {
	BaseRevision   int64       `json:"baseRevision"`
	ParentID       *string     `json:"parentId,omitempty"`
	MoveToRoot     bool        `json:"moveToRoot,omitempty"`
	EncMeta        httpx.Bytes `json:"encMeta,omitempty"`
	WrappedItemKey httpx.Bytes `json:"wrappedItemKey,omitempty"`
	KeyEpoch       int64       `json:"keyEpoch,omitempty"`
	EncPayload     httpx.Bytes `json:"encPayload,omitempty"`
}

// updateItem uses optimistic concurrency: the write applies only if
// baseRevision matches. On 409 the client runs its merge policy (docs/SYNC.md).
func (s *Service) updateItem(w http.ResponseWriter, r *http.Request) {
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
	var req updateItemReq
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if int64(len(req.EncPayload)) > s.cfg.MaxInlineBytes {
		httpx.Fail(w, r, httpx.Err(413, "too_large", "payload too large; store as a file"))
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
		if cur.DeletedAt != nil {
			return httpx.Err(409, "in_trash", "restore the item before editing")
		}
		if req.EncPayload != nil && (cur.Kind == "file" || cur.Kind == "folder") {
			return httpx.Err(400, "bad_item", "files change via versions")
		}
		parent := cur.ParentID
		if req.MoveToRoot {
			parent = nil
		} else if req.ParentID != nil {
			parent = req.ParentID
		}
		if err := checkParent(tx, a.SpaceID, parent, id); err != nil {
			return err
		}
		rev, err := bump(tx, a.SpaceID, id, "upsert")
		if err != nil {
			return err
		}
		meta, wik, epoch, payload, size := cur.EncMeta, cur.WrappedItemKey, cur.KeyEpoch, cur.EncPayload, cur.SizeBytes
		if req.EncMeta != nil {
			meta = req.EncMeta
		}
		if req.WrappedItemKey != nil {
			wik, epoch = req.WrappedItemKey, req.KeyEpoch
		}
		if req.EncPayload != nil {
			payload, size = req.EncPayload, int64(len(req.EncPayload))
		}
		_, err = tx.Exec(`UPDATE items SET parent_id = ?, enc_meta = ?, wrapped_item_key = ?, key_epoch = ?, enc_payload = ?, size_bytes = ?, revision = ?, updated_at = ?, updated_by = ?, updated_device = ? WHERE id = ?`,
			parent, []byte(meta), []byte(wik), epoch, nilIfEmpty(payload), size, rev, time.Now().Unix(), p.UserID, nullStr(p.DeviceID), id)
		if err != nil {
			return err
		}
		it, err = loadItem(r.Context(), tx, id)
		return err
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "item.update", id, map[string]any{"kind": it.Kind})
	httpx.JSON(w, 200, it)
}

// deleteItem moves an item (and its subtree) to the trash, or purges it if
// ?purge=1 and it is already trashed.
func (s *Service) deleteItem(w http.ResponseWriter, r *http.Request) {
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
	base, _ := strconv.ParseInt(r.URL.Query().Get("baseRevision"), 10, 64)
	purge := r.URL.Query().Get("purge") == "1"
	action := "item.trash"
	err = db.Tx(r.Context(), s.db, func(tx *sql.Tx) error {
		cur, err := loadItem(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if cur.Revision != base {
			return conflict(cur)
		}
		ids, err := subtree(tx, id)
		if err != nil {
			return err
		}
		if purge {
			if cur.DeletedAt == nil {
				return httpx.Err(409, "not_in_trash", "trash the item before purging")
			}
			action = "item.purge"
			return purgeItems(tx, a.SpaceID, ids)
		}
		now := time.Now().Unix()
		for _, cid := range ids {
			rev, err := bump(tx, a.SpaceID, cid, "delete")
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE items SET deleted_at = ?, revision = ?, updated_at = ?, updated_by = ? WHERE id = ? AND deleted_at IS NULL`, now, rev, now, p.UserID, cid); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, action, id, nil)
	w.WriteHeader(204)
}

// purgeItems deletes rows children-first; chunk blobs become unreferenced and the GC removes them.
func purgeItems(tx *sql.Tx, spaceID string, ids []string) error {
	for i := len(ids) - 1; i >= 0; i-- {
		if _, err := tx.Exec(`DELETE FROM items WHERE id = ?`, ids[i]); err != nil {
			return err
		}
		if _, err := bump(tx, spaceID, ids[i], "purge"); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) restoreItem(w http.ResponseWriter, r *http.Request) {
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
	var it *Item
	err = db.Tx(r.Context(), s.db, func(tx *sql.Tx) error {
		cur, err := loadItem(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if cur.DeletedAt == nil {
			it = cur
			return nil
		}
		// If the parent is gone or trashed, restore to the space root.
		if cur.ParentID != nil && checkParent(tx, a.SpaceID, cur.ParentID, id) != nil {
			if _, err := tx.Exec(`UPDATE items SET parent_id = NULL WHERE id = ?`, id); err != nil {
				return err
			}
		}
		ids, err := subtree(tx, id)
		if err != nil {
			return err
		}
		for _, cid := range ids { // restore only what was trashed together with this item
			rev, err := bump(tx, a.SpaceID, cid, "restore")
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE items SET deleted_at = NULL, revision = ? WHERE id = ? AND deleted_at = ?`, rev, cid, *cur.DeletedAt); err != nil {
				return err
			}
		}
		it, err = loadItem(r.Context(), tx, id)
		return err
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "item.restore", id, nil)
	httpx.JSON(w, 200, it)
}

// subtree returns id and all descendants, parents before children.
func subtree(tx *sql.Tx, id string) ([]string, error) {
	rows, err := tx.Query(`WITH RECURSIVE t(id, d) AS (SELECT ?, 0 UNION ALL SELECT i.id, t.d+1 FROM items i JOIN t ON i.parent_id = t.id WHERE t.d < 256)
		SELECT id FROM t ORDER BY d`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ---- sync feed ----

// changes returns, per item, the latest change after `since` in spaces the
// caller belongs to, with the current item snapshot inlined.
func (s *Service) changes(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	rows, err := s.db.QueryContext(r.Context(), `
		SELECT c.seq, c.space_id, COALESCE(c.item_id,''), c.op FROM changes c
		JOIN (SELECT MAX(seq) AS seq FROM changes
		      WHERE seq > ? AND space_id IN (SELECT space_id FROM space_members WHERE user_id = ?)
		      GROUP BY space_id, item_id) last ON last.seq = c.seq
		ORDER BY c.seq LIMIT ?`, since, p.UserID, limit+1)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	type change struct {
		Seq     int64  `json:"seq"`
		SpaceID string `json:"spaceId"`
		ItemID  string `json:"itemId,omitempty"`
		Op      string `json:"op"`
		Item    *Item  `json:"item,omitempty"`
	}
	var out []change
	for rows.Next() {
		var c change
		if err := rows.Scan(&c.Seq, &c.SpaceID, &c.ItemID, &c.Op); err != nil {
			rows.Close()
			httpx.Fail(w, r, err)
			return
		}
		out = append(out, c)
	}
	rows.Close()
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	cursor := since
	for i := range out {
		cursor = out[i].Seq
		if out[i].ItemID != "" && out[i].Op != "purge" {
			if it, err := loadItem(r.Context(), s.db, out[i].ItemID); err == nil {
				out[i].Item = it
			} else {
				out[i].Op = "purge"
			}
		}
	}
	if out == nil {
		out = []change{}
	}
	httpx.JSON(w, 200, map[string]any{"cursor": cursor, "hasMore": hasMore, "changes": out})
}

// ---- helpers ----

func nilIfEmpty(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func parseVersion(s string) (int64, error) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("bad version")
	}
	return n, nil
}
