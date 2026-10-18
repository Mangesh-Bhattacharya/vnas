package content

import (
	"database/sql"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/vnas/vnas/server/internal/auth"
	"github.com/vnas/vnas/server/internal/db"
	"github.com/vnas/vnas/server/internal/httpx"
	"github.com/vnas/vnas/server/internal/storage"
)

// Upload protocol (resumable and delta-aware):
//  1. client splits the file into 4 MiB chunks, encrypts each, computes chunk ids
//  2. POST /spaces/{sid}/chunks/missing {ids} → which ids the server lacks
//  3. PUT each missing chunk (any order, retry-safe, survives disconnects)
//  4. POST /items/{id}/versions with the encrypted manifest + ordered id list
// Unchanged chunks of an edited file are never re-uploaded.

func (s *Service) missingChunks(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	a, err := s.spaceAccess(r.Context(), p, chi.URLParam(r, "sid"))
	if err != nil {
		httpx.Fail(w, r, err)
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
		if err := s.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM chunks WHERE space_id = ? AND id = ?`, a.SpaceID, id).Scan(&n); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		if n == 0 {
			missing = append(missing, id)
		}
	}
	httpx.JSON(w, 200, map[string]any{"missing": missing})
}

func (s *Service) putChunk(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	a, err := s.spaceAccess(r.Context(), p, chi.URLParam(r, "sid"))
	if err == nil {
		err = a.requireWrite(p)
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	cid := chi.URLParam(r, "cid")
	key, err := storage.Key(a.SpaceID, cid)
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
	s.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM chunks WHERE space_id = ? AND id = ?`, a.SpaceID, cid).Scan(&exists)
	if exists > 0 {
		io.Copy(io.Discard, io.LimitReader(r.Body, size))
		w.WriteHeader(204) // idempotent: already stored
		return
	}
	if err := s.checkQuota(r, a.OwnerID, size); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := s.blobs.Put(r.Context(), key, http.MaxBytesReader(w, r.Body, size), size); err != nil {
		httpx.Fail(w, r, httpx.Err(400, "upload_failed", "chunk upload incomplete; retry"))
		return
	}
	_, err = s.db.ExecContext(r.Context(), `INSERT INTO chunks(space_id, id, size_bytes, created_at) VALUES (?,?,?,?) ON CONFLICT DO NOTHING`, a.SpaceID, cid, size, time.Now().Unix())
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	w.WriteHeader(201)
}

func (s *Service) checkQuota(r *http.Request, ownerID string, add int64) error {
	var quota, used int64
	if err := s.db.QueryRowContext(r.Context(), `SELECT quota_bytes FROM users WHERE id = ?`, ownerID).Scan(&quota); err != nil {
		return err
	}
	if quota == 0 {
		return nil
	}
	s.db.QueryRowContext(r.Context(), `SELECT COALESCE(SUM(c.size_bytes),0) FROM chunks c JOIN spaces sp ON sp.id = c.space_id WHERE sp.owner_id = ?`, ownerID).Scan(&used)
	if used+add > quota {
		return httpx.Err(507, "quota_exceeded", "storage quota exceeded")
	}
	return nil
}

func (s *Service) getChunk(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	a, err := s.spaceAccess(r.Context(), p, chi.URLParam(r, "sid"))
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.streamChunk(w, r, a.SpaceID, chi.URLParam(r, "cid"))
}

func (s *Service) streamChunk(w http.ResponseWriter, r *http.Request, spaceID, cid string) {
	key, err := storage.Key(spaceID, cid)
	if err != nil {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	rc, size, err := s.blobs.Get(r.Context(), key)
	if errors.Is(err, storage.ErrNotFound) {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rc.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	// Content-addressed and immutable: clients may cache aggressively.
	w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
	io.Copy(w, rc)
}

type versionOut struct {
	VersionNo   int64       `json:"versionNo"`
	EncManifest httpx.Bytes `json:"encManifest"`
	SizeBytes   int64       `json:"sizeBytes"`
	CreatedAt   int64       `json:"createdAt"`
	CreatedBy   string      `json:"createdBy"`
	Device      string      `json:"createdDevice,omitempty"`
	Chunks      []string    `json:"chunks,omitempty"`
}

func (s *Service) listVersions(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	id := chi.URLParam(r, "id")
	if _, err := s.itemAccess(r.Context(), p, id); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	rows, err := s.db.QueryContext(r.Context(), `SELECT version_no, size_bytes, created_at, created_by, COALESCE(created_device,'') FROM item_versions WHERE item_id = ? ORDER BY version_no DESC`, id)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	out := []versionOut{}
	for rows.Next() {
		var v versionOut
		if err := rows.Scan(&v.VersionNo, &v.SizeBytes, &v.CreatedAt, &v.CreatedBy, &v.Device); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		out = append(out, v)
	}
	httpx.JSON(w, 200, map[string]any{"versions": out})
}

func (s *Service) getVersion(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	id := chi.URLParam(r, "id")
	if _, err := s.itemAccess(r.Context(), p, id); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	n, err := parseVersion(chi.URLParam(r, "n"))
	if err != nil {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	v, err := s.loadVersion(r, id, n)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, v)
}

func (s *Service) loadVersion(r *http.Request, itemID string, n int64) (*versionOut, error) {
	v := versionOut{VersionNo: n}
	err := s.db.QueryRowContext(r.Context(), `SELECT enc_manifest, size_bytes, created_at, created_by, COALESCE(created_device,'') FROM item_versions WHERE item_id = ? AND version_no = ?`, itemID, n).
		Scan((*[]byte)(&v.EncManifest), &v.SizeBytes, &v.CreatedAt, &v.CreatedBy, &v.Device)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, httpx.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(r.Context(), `SELECT chunk_id FROM version_chunks WHERE item_id = ? AND version_no = ? ORDER BY idx`, itemID, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	v.Chunks = []string{}
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		v.Chunks = append(v.Chunks, c)
	}
	return &v, rows.Err()
}

// commitVersion atomically publishes a new file version once all chunks exist.
// Restoring an old version is just committing its manifest again.
func (s *Service) commitVersion(w http.ResponseWriter, r *http.Request) {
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
		BaseRevision int64       `json:"baseRevision"`
		EncManifest  httpx.Bytes `json:"encManifest"`
		EncMeta      httpx.Bytes `json:"encMeta,omitempty"` // updated size/mtime in the encrypted metadata
		SizeBytes    int64       `json:"sizeBytes"`
		Chunks       []string    `json:"chunks"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if len(req.EncManifest) == 0 || len(req.EncManifest) > 4<<20 || req.SizeBytes < 0 || len(req.Chunks) > 1_000_000 {
		httpx.Fail(w, r, httpx.ErrBadRequest)
		return
	}
	var it *Item
	err = db.Tx(r.Context(), s.db, func(tx *sql.Tx) error {
		cur, err := loadItem(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if cur.Kind != "file" {
			return httpx.Err(400, "bad_item", "only files have versions")
		}
		if cur.Revision != req.BaseRevision {
			return conflict(cur)
		}
		for _, c := range req.Chunks {
			var n int
			if !httpx.ValidChunkID(c) {
				return httpx.ErrBadRequest
			}
			if err := tx.QueryRow(`SELECT COUNT(*) FROM chunks WHERE space_id = ? AND id = ?`, a.SpaceID, c).Scan(&n); err != nil {
				return err
			}
			if n == 0 {
				return httpx.Err(409, "missing_chunks", "upload all chunks before committing")
			}
		}
		ver := cur.CurrentVersion + 1
		now := time.Now().Unix()
		if _, err := tx.Exec(`INSERT INTO item_versions(item_id, version_no, enc_manifest, size_bytes, created_at, created_by, created_device) VALUES (?,?,?,?,?,?,?)`,
			id, ver, []byte(req.EncManifest), req.SizeBytes, now, p.UserID, nullStr(p.DeviceID)); err != nil {
			return err
		}
		for i, c := range req.Chunks {
			if _, err := tx.Exec(`INSERT INTO version_chunks(item_id, version_no, idx, space_id, chunk_id) VALUES (?,?,?,?,?)`, id, ver, i, a.SpaceID, c); err != nil {
				return err
			}
		}
		rev, err := bump(tx, a.SpaceID, id, "upsert")
		if err != nil {
			return err
		}
		meta := cur.EncMeta
		if req.EncMeta != nil {
			meta = req.EncMeta
		}
		if _, err := tx.Exec(`UPDATE items SET current_version = ?, size_bytes = ?, enc_meta = ?, revision = ?, updated_at = ?, updated_by = ?, updated_device = ? WHERE id = ?`,
			ver, req.SizeBytes, []byte(meta), rev, now, p.UserID, nullStr(p.DeviceID), id); err != nil {
			return err
		}
		it, err = loadItem(r.Context(), tx, id)
		return err
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "file.version", id, map[string]any{"version": it.CurrentVersion, "size": req.SizeBytes})
	httpx.JSON(w, 201, it)
}
