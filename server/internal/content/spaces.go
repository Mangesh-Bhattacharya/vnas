package content

import (
	"database/sql"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/vnas/vnas/server/internal/auth"
	"github.com/vnas/vnas/server/internal/db"
	"github.com/vnas/vnas/server/internal/httpx"
)

type spaceOut struct {
	ID              string      `json:"id"`
	Kind            string      `json:"kind"`
	OwnerID         string      `json:"ownerId"`
	EncMeta         httpx.Bytes `json:"encMeta"`
	KeyEpoch        int64       `json:"keyEpoch"`
	Role            string      `json:"role"`
	WrappedSpaceKey httpx.Bytes `json:"wrappedSpaceKey"`
	MemberKeyEpoch  int64       `json:"memberKeyEpoch"`
	CreatedAt       int64       `json:"createdAt"`
}

func (s *Service) listSpaces(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	rows, err := s.db.QueryContext(r.Context(), `SELECT sp.id, sp.kind, sp.owner_id, sp.enc_meta, sp.key_epoch, m.role, m.wrapped_space_key, m.key_epoch, sp.created_at
		FROM spaces sp JOIN space_members m ON m.space_id = sp.id WHERE m.user_id = ? ORDER BY sp.created_at`, p.UserID)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	out := []spaceOut{}
	for rows.Next() {
		var o spaceOut
		if err := rows.Scan(&o.ID, &o.Kind, &o.OwnerID, (*[]byte)(&o.EncMeta), &o.KeyEpoch, &o.Role, (*[]byte)(&o.WrappedSpaceKey), &o.MemberKeyEpoch, &o.CreatedAt); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		out = append(out, o)
	}
	httpx.JSON(w, 200, map[string]any{"spaces": out})
}

func (s *Service) createSpace(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	if !p.CanCreateSpaces() {
		httpx.Fail(w, r, httpx.ErrForbidden)
		return
	}
	var req struct {
		ID              string      `json:"id"`
		Kind            string      `json:"kind"`
		EncMeta         httpx.Bytes `json:"encMeta"`
		WrappedSpaceKey httpx.Bytes `json:"wrappedSpaceKey"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if !httpx.ValidID(req.ID) || allowedKinds[req.Kind] == nil || len(req.EncMeta) == 0 || len(req.WrappedSpaceKey) == 0 {
		httpx.Fail(w, r, httpx.ErrBadRequest)
		return
	}
	now := time.Now().Unix()
	err := db.Tx(r.Context(), s.db, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO spaces(id, owner_id, kind, enc_meta, created_at) VALUES (?,?,?,?,?)`, req.ID, p.UserID, req.Kind, []byte(req.EncMeta), now); err != nil {
			if db.IsUniqueViolation(err) {
				return httpx.Err(409, "exists", "space id exists")
			}
			return err
		}
		if _, err := tx.Exec(`INSERT INTO space_members(space_id, user_id, role, wrapped_space_key, key_epoch, granted_by, created_at) VALUES (?,?,'owner',?,1,?,?)`,
			req.ID, p.UserID, []byte(req.WrappedSpaceKey), p.UserID, now); err != nil {
			return err
		}
		_, err := bump(tx, req.ID, "", "space")
		return err
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "space.create", req.ID, map[string]any{"kind": req.Kind})
	httpx.JSON(w, 201, map[string]any{"id": req.ID})
}

func (s *Service) updateSpace(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	a, err := s.spaceAccess(r.Context(), p, chi.URLParam(r, "sid"))
	if err == nil {
		err = a.requireWrite(p)
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var req struct {
		EncMeta httpx.Bytes `json:"encMeta"`
	}
	if err := httpx.Decode(r, &req); err != nil || len(req.EncMeta) == 0 {
		httpx.Fail(w, r, httpx.ErrBadRequest)
		return
	}
	err = db.Tx(r.Context(), s.db, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE spaces SET enc_meta = ? WHERE id = ?`, []byte(req.EncMeta), a.SpaceID); err != nil {
			return err
		}
		_, err := bump(tx, a.SpaceID, "", "space")
		return err
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Service) deleteSpace(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	a, err := s.spaceAccess(r.Context(), p, chi.URLParam(r, "sid"))
	if err == nil {
		err = a.requireOwner()
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	err = db.Tx(r.Context(), s.db, func(tx *sql.Tx) error {
		if _, err := bump(tx, a.SpaceID, "", "space_deleted"); err != nil {
			return err
		}
		// Items reference each other via parent_id; drop the hierarchy first.
		if _, err := tx.Exec(`UPDATE items SET parent_id = NULL WHERE space_id = ?`, a.SpaceID); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM items WHERE space_id = ?`, a.SpaceID); err != nil {
			return err
		}
		// Chunk rows stay until the GC deletes their blobs (it needs the keys).
		_, err := tx.Exec(`DELETE FROM space_members WHERE space_id = ?`, a.SpaceID)
		return err
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "space.delete", a.SpaceID, nil)
	w.WriteHeader(204)
}

// ---- members ----

func (s *Service) listMembers(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	a, err := s.spaceAccess(r.Context(), p, chi.URLParam(r, "sid"))
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	// Public keys are included so the owner's client can re-seal a rotated key
	// to every member and verify manifest signatures.
	rows, err := s.db.QueryContext(r.Context(), `SELECT m.user_id, u.email, m.role, m.key_epoch, m.created_at, u.public_box_key, u.public_sign_key
		FROM space_members m JOIN users u ON u.id = m.user_id WHERE m.space_id = ?`, a.SpaceID)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var uid, email, role string
		var epoch, created int64
		var box, sign []byte
		if err := rows.Scan(&uid, &email, &role, &epoch, &created, &box, &sign); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		out = append(out, map[string]any{"userId": uid, "email": email, "role": role, "keyEpoch": epoch, "createdAt": created,
			"publicBoxKey": httpx.Bytes(box), "publicSignKey": httpx.Bytes(sign)})
	}
	httpx.JSON(w, 200, map[string]any{"members": out})
}

// putMember shares a space: the client has sealed the space key to the
// recipient's public box key, so the server only relays an opaque blob.
func (s *Service) putMember(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	a, err := s.spaceAccess(r.Context(), p, chi.URLParam(r, "sid"))
	if err == nil {
		err = a.requireOwner()
	}
	if err == nil && !p.CanCreateSpaces() {
		err = httpx.ErrForbidden
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	uid := chi.URLParam(r, "uid")
	var req struct {
		Role            string      `json:"role"`
		WrappedSpaceKey httpx.Bytes `json:"wrappedSpaceKey"`
		KeyEpoch        int64       `json:"keyEpoch"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if (req.Role != "editor" && req.Role != "viewer") || uid == p.UserID || len(req.WrappedSpaceKey) == 0 {
		httpx.Fail(w, r, httpx.Err(400, "bad_member", "role must be editor or viewer; cannot change own role"))
		return
	}
	err = db.Tx(r.Context(), s.db, func(tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE id = ? AND status = 'active'`, uid).Scan(&exists); err != nil || exists == 0 {
			return httpx.ErrNotFound
		}
		_, err := tx.Exec(`INSERT INTO space_members(space_id, user_id, role, wrapped_space_key, key_epoch, granted_by, created_at) VALUES (?,?,?,?,?,?,?)
			ON CONFLICT(space_id, user_id) DO UPDATE SET role = excluded.role, wrapped_space_key = excluded.wrapped_space_key, key_epoch = excluded.key_epoch`,
			a.SpaceID, uid, req.Role, []byte(req.WrappedSpaceKey), req.KeyEpoch, p.UserID, time.Now().Unix())
		if err != nil {
			return err
		}
		_, err = bump(tx, a.SpaceID, "", "member")
		return err
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "share.member.put", a.SpaceID, map[string]any{"user": uid, "role": req.Role})
	w.WriteHeader(204)
}

// removeMember revokes access. Because the removed user may have kept the
// space key, the owner's client should follow up with /rotate.
func (s *Service) removeMember(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	uid := chi.URLParam(r, "uid")
	a, err := s.spaceAccess(r.Context(), p, chi.URLParam(r, "sid"))
	if err == nil && uid != p.UserID { // anyone may leave; only the owner may remove others
		err = a.requireOwner()
	}
	if err == nil && uid == a.OwnerID {
		err = httpx.Err(400, "owner", "the owner cannot be removed")
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	err = db.Tx(r.Context(), s.db, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM space_members WHERE space_id = ? AND user_id = ?`, a.SpaceID, uid); err != nil {
			return err
		}
		_, err := bump(tx, a.SpaceID, "", "member")
		return err
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "share.member.remove", a.SpaceID, map[string]any{"user": uid})
	w.WriteHeader(204)
}

// rotateSpaceKey installs a new space-key epoch for every current member at
// once. Clients then lazily re-wrap item keys under the new space key; new
// content uses the new epoch immediately.
func (s *Service) rotateSpaceKey(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	a, err := s.spaceAccess(r.Context(), p, chi.URLParam(r, "sid"))
	if err == nil {
		err = a.requireOwner()
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var req struct {
		NewEpoch int64 `json:"newEpoch"`
		Members  []struct {
			UserID          string      `json:"userId"`
			WrappedSpaceKey httpx.Bytes `json:"wrappedSpaceKey"`
		} `json:"members"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	err = db.Tx(r.Context(), s.db, func(tx *sql.Tx) error {
		var epoch, count int64
		if err := tx.QueryRow(`SELECT key_epoch FROM spaces WHERE id = ?`, a.SpaceID).Scan(&epoch); err != nil {
			return err
		}
		if req.NewEpoch != epoch+1 {
			return httpx.Err(409, "epoch", "newEpoch must be current+1")
		}
		if err := tx.QueryRow(`SELECT COUNT(*) FROM space_members WHERE space_id = ?`, a.SpaceID).Scan(&count); err != nil {
			return err
		}
		if int64(len(req.Members)) != count {
			return httpx.Err(409, "members_changed", "provide a wrapped key for exactly the current members")
		}
		for _, m := range req.Members {
			res, err := tx.Exec(`UPDATE space_members SET wrapped_space_key = ?, key_epoch = ? WHERE space_id = ? AND user_id = ?`, []byte(m.WrappedSpaceKey), req.NewEpoch, a.SpaceID, m.UserID)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return httpx.Err(409, "members_changed", "unknown member "+m.UserID)
			}
		}
		if _, err := tx.Exec(`UPDATE spaces SET key_epoch = ? WHERE id = ?`, req.NewEpoch, a.SpaceID); err != nil {
			return err
		}
		_, err := bump(tx, a.SpaceID, "", "member")
		return err
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "space.rotate_key", a.SpaceID, map[string]any{"epoch": req.NewEpoch})
	w.WriteHeader(204)
}
