package content

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/vnas/vnas/server/internal/auth"
	"github.com/vnas/vnas/server/internal/httpx"
)

// Share links are end-to-end encrypted too. The client generates a random
// link key, wraps the item key with it (enc_bundle), and builds
//   https://host/s/<token>#<linkKey>
// Browsers never send the #fragment to the server, so the server can serve
// the ciphertext but cannot read it.

const maxLinkTTL = 90 * 24 * time.Hour

func (s *Service) createLink(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	id := chi.URLParam(r, "id")
	a, err := s.itemAccess(r.Context(), p, id)
	if err == nil {
		err = a.requireWrite(p)
	}
	if err == nil && !p.CanCreateSpaces() {
		err = httpx.ErrForbidden // guests cannot publish links
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var req struct {
		EncBundle    httpx.Bytes `json:"encBundle"`
		ExpiresAt    int64       `json:"expiresAt"`
		MaxDownloads int64       `json:"maxDownloads"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	now := time.Now()
	if len(req.EncBundle) == 0 || req.ExpiresAt <= now.Unix() || req.ExpiresAt > now.Add(maxLinkTTL).Unix() || req.MaxDownloads < 0 {
		httpx.Fail(w, r, httpx.Err(400, "bad_link", "expiry required, at most 90 days"))
		return
	}
	var kind string
	s.db.QueryRowContext(r.Context(), `SELECT kind FROM items WHERE id = ?`, id).Scan(&kind)
	if kind == "secret" || kind == "folder" {
		httpx.Fail(w, r, httpx.Err(400, "bad_link", "links are for files and notes; share secrets with a user or shared vault"))
		return
	}
	raw := make([]byte, 32)
	rand.Read(raw)
	token := base64.RawURLEncoding.EncodeToString(raw)
	lid := make([]byte, 16)
	rand.Read(lid)
	linkID := hex.EncodeToString(lid)
	_, err = s.db.ExecContext(r.Context(), `INSERT INTO share_links(id, token_hash, item_id, created_by, enc_bundle, expires_at, max_downloads, created_at) VALUES (?,?,?,?,?,?,?,?)`,
		linkID, tokenHash(token), id, p.UserID, []byte(req.EncBundle), req.ExpiresAt, req.MaxDownloads, now.Unix())
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "share.link.create", id, map[string]any{"link": linkID, "expiresAt": req.ExpiresAt})
	httpx.JSON(w, 201, map[string]any{"id": linkID, "token": token, "url": s.cfg.PublicURL + "/s/" + token})
}

func (s *Service) listLinks(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	id := chi.URLParam(r, "id")
	if _, err := s.itemAccess(r.Context(), p, id); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	rows, err := s.db.QueryContext(r.Context(), `SELECT id, created_by, expires_at, max_downloads, downloads, revoked_at, created_at FROM share_links WHERE item_id = ? ORDER BY created_at DESC`, id)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var lid, by string
		var exp, max, dl, created int64
		var revoked sql.NullInt64
		if err := rows.Scan(&lid, &by, &exp, &max, &dl, &revoked, &created); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		out = append(out, map[string]any{"id": lid, "createdBy": by, "expiresAt": exp, "maxDownloads": max, "downloads": dl, "revoked": revoked.Valid, "createdAt": created})
	}
	httpx.JSON(w, 200, map[string]any{"links": out})
}

func (s *Service) revokeLink(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	lid := chi.URLParam(r, "lid")
	var itemID string
	if err := s.db.QueryRowContext(r.Context(), `SELECT item_id FROM share_links WHERE id = ?`, lid).Scan(&itemID); err != nil {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	a, err := s.itemAccess(r.Context(), p, itemID)
	if err == nil {
		err = a.requireWrite(p)
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.db.ExecContext(r.Context(), `UPDATE share_links SET revoked_at = ? WHERE id = ?`, time.Now().Unix(), lid)
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "share.link.revoke", itemID, map[string]any{"link": lid})
	w.WriteHeader(204)
}

func tokenHash(t string) []byte {
	h := sha256.Sum256([]byte(t))
	return h[:]
}

type linkRow struct {
	id, itemID, spaceID string
	bundle              []byte
}

func (s *Service) resolveLink(r *http.Request, countDownload bool) (*linkRow, error) {
	var l linkRow
	var exp, max, dl int64
	var revoked sql.NullInt64
	err := s.db.QueryRowContext(r.Context(), `SELECT l.id, l.item_id, i.space_id, l.enc_bundle, l.expires_at, l.max_downloads, l.downloads, l.revoked_at
		FROM share_links l JOIN items i ON i.id = l.item_id WHERE l.token_hash = ? AND i.deleted_at IS NULL`, tokenHash(chi.URLParam(r, "token"))).
		Scan(&l.id, &l.itemID, &l.spaceID, &l.bundle, &exp, &max, &dl, &revoked)
	if errors.Is(err, sql.ErrNoRows) || revoked.Valid || exp < time.Now().Unix() || (max > 0 && dl >= max && countDownload) {
		return nil, httpx.Err(404, "link_gone", "link expired, revoked, or exhausted")
	}
	if err != nil {
		return nil, err
	}
	if countDownload {
		s.db.ExecContext(r.Context(), `UPDATE share_links SET downloads = downloads + 1 WHERE id = ?`, l.id)
	}
	return &l, nil
}

func (s *Service) openLink(w http.ResponseWriter, r *http.Request) {
	l, err := s.resolveLink(r, true)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	it, err := loadItem(r.Context(), s.db, l.itemID)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	out := map[string]any{"kind": it.Kind, "encMeta": it.EncMeta, "encBundle": httpx.Bytes(l.bundle), "encPayload": it.EncPayload}
	if it.Kind == "file" && it.CurrentVersion > 0 {
		v, err := s.loadVersion(r, it.ID, it.CurrentVersion)
		if err != nil {
			httpx.Fail(w, r, err)
			return
		}
		out["version"] = v
	}
	s.audit.Record(r.Context(), "", "", "share.link.open", l.itemID, map[string]any{"link": l.id})
	httpx.JSON(w, 200, out)
}

// linkChunk serves only chunks of the shared item's current version.
func (s *Service) linkChunk(w http.ResponseWriter, r *http.Request) {
	l, err := s.resolveLink(r, false)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	cid := chi.URLParam(r, "cid")
	var n int
	s.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM version_chunks vc JOIN items i ON i.id = vc.item_id AND i.current_version = vc.version_no WHERE vc.item_id = ? AND vc.chunk_id = ?`, l.itemID, cid).Scan(&n)
	if n == 0 {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	s.streamChunk(w, r, l.spaceID, cid)
}
