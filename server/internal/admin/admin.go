// Package admin is user/role management, invites, groups and audit review.
// Administrators manage accounts but hold no keys: they cannot read anyone's
// files, notes or vault (docs/SECURITY.md §3).
package admin

import (
	"database/sql"
	"encoding/base32"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/vnas/vnas/server/internal/audit"
	"github.com/vnas/vnas/server/internal/auth"
	"github.com/vnas/vnas/server/internal/db"
	"github.com/vnas/vnas/server/internal/httpx"
	"github.com/vnas/vnas/server/internal/keys"
	"github.com/vnas/vnas/server/internal/ops"
)

type Service struct {
	db    *sql.DB
	keys  *keys.Server
	audit *audit.Log
	ops   *ops.Ops
}

func NewService(d *sql.DB, k *keys.Server, a *audit.Log, o *ops.Ops) *Service {
	return &Service{db: d, keys: k, audit: a, ops: o}
}

func (s *Service) Routes(r chi.Router) {
	r.Get("/users", s.listUsers)
	r.Patch("/users/{id}", s.patchUser)
	r.Post("/invites", s.createInvite)
	r.Get("/audit", s.auditLog)
	r.Get("/stats", s.stats)
	r.Post("/groups", s.createGroup)
	r.Put("/groups/{gid}/members/{uid}", s.addGroupMember)
	r.Delete("/groups/{gid}/members/{uid}", s.removeGroupMember)
}

// GroupRoutes is readable by all non-guest users: sharing with a group means
// the client seals the space key to each member's public key.
func (s *Service) GroupRoutes(r chi.Router) {
	r.Get("/groups", s.listGroups)
}

func (s *Service) listUsers(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.QueryContext(r.Context(), `SELECT u.id, u.email, u.role, u.status, u.totp_secret_enc IS NOT NULL, u.quota_bytes, u.created_at,
		(SELECT MAX(last_seen_at) FROM devices d WHERE d.user_id = u.id),
		(SELECT COALESCE(SUM(c.size_bytes),0) FROM chunks c JOIN spaces sp ON sp.id = c.space_id WHERE sp.owner_id = u.id)
		FROM users u ORDER BY u.created_at`)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, email, role, status string
		var mfa bool
		var quota, created, used int64
		var seen sql.NullInt64
		if err := rows.Scan(&id, &email, &role, &status, &mfa, &quota, &created, &seen, &used); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		out = append(out, map[string]any{"id": id, "email": email, "role": role, "status": status, "mfaEnabled": mfa, "quotaBytes": quota, "usedBytes": used, "createdAt": created, "lastSeenAt": seen.Int64})
	}
	httpx.JSON(w, 200, map[string]any{"users": out})
}

func (s *Service) patchUser(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	id := chi.URLParam(r, "id")
	var req struct {
		Role       *string `json:"role"`
		Status     *string `json:"status"`
		QuotaBytes *int64  `json:"quotaBytes"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	err := db.Tx(r.Context(), s.db, func(tx *sql.Tx) error {
		if req.Role != nil {
			switch auth.Role(*req.Role) {
			case auth.RoleAdmin, auth.RoleUser, auth.RoleReadOnly, auth.RoleGuest:
			default:
				return httpx.Err(400, "bad_role", "unknown role")
			}
			if _, err := tx.Exec(`UPDATE users SET role = ? WHERE id = ?`, *req.Role, id); err != nil {
				return err
			}
		}
		if req.Status != nil {
			if *req.Status != "active" && *req.Status != "disabled" {
				return httpx.Err(400, "bad_status", "active|disabled")
			}
			if _, err := tx.Exec(`UPDATE users SET status = ? WHERE id = ?`, *req.Status, id); err != nil {
				return err
			}
			if *req.Status == "disabled" {
				if _, err := tx.Exec(`DELETE FROM sessions WHERE user_id = ?`, id); err != nil {
					return err
				}
			}
		}
		if req.QuotaBytes != nil {
			if _, err := tx.Exec(`UPDATE users SET quota_bytes = ? WHERE id = ?`, max(*req.QuotaBytes, 0), id); err != nil {
				return err
			}
		}
		var admins int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active'`).Scan(&admins); err != nil {
			return err
		}
		if admins == 0 {
			return httpx.Err(409, "last_admin", "at least one active admin must remain")
		}
		return nil
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "admin.user.update", id, map[string]any{"role": req.Role, "status": req.Status, "quota": req.QuotaBytes})
	w.WriteHeader(204)
}

func (s *Service) createInvite(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	var req struct {
		Role     string `json:"role"`
		TTLHours int    `json:"ttlHours"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if req.Role == "" {
		req.Role = "user"
	}
	if req.TTLHours <= 0 || req.TTLHours > 24*14 {
		req.TTLHours = 72
	}
	code := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(keys.Random(15))
	exp := time.Now().Add(time.Duration(req.TTLHours) * time.Hour).Unix()
	_, err := s.db.ExecContext(r.Context(), `INSERT INTO invites(code_hash, role, created_by, expires_at) VALUES (?,?,?,?)`, s.keys.MAC("invite", []byte(code)), req.Role, p.UserID, exp)
	if err != nil {
		httpx.Fail(w, r, httpx.Err(400, "bad_invite", "invalid role"))
		return
	}
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "admin.invite.create", "", map[string]any{"role": req.Role, "expiresAt": exp})
	httpx.JSON(w, 201, map[string]any{"code": code, "role": req.Role, "expiresAt": exp})
}

func (s *Service) auditLog(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	entries, err := audit.Query(r.Context(), s.db, before, limit, q.Get("user"))
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if entries == nil {
		entries = []audit.Entry{}
	}
	httpx.JSON(w, 200, map[string]any{"entries": entries})
}

func (s *Service) stats(w http.ResponseWriter, r *http.Request) {
	var users, devices, items, stored int64
	s.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM users`).Scan(&users)
	s.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM devices WHERE revoked_at IS NULL`).Scan(&devices)
	s.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM items`).Scan(&items)
	s.db.QueryRowContext(r.Context(), `SELECT COALESCE(SUM(size_bytes),0) FROM chunks`).Scan(&stored)
	free, total, _ := s.ops.DiskUsage()
	httpx.JSON(w, 200, map[string]any{"users": users, "devices": devices, "items": items, "storedBytes": stored, "diskFreeBytes": free, "diskTotalBytes": total})
}

func (s *Service) createGroup(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	var req struct {
		Name string `json:"name"`
	}
	if err := httpx.Decode(r, &req); err != nil || req.Name == "" || len(req.Name) > 100 {
		httpx.Fail(w, r, httpx.ErrBadRequest)
		return
	}
	id := hexID()
	if _, err := s.db.ExecContext(r.Context(), `INSERT INTO groups(id, name, created_at) VALUES (?,?,?)`, id, req.Name, time.Now().Unix()); err != nil {
		httpx.Fail(w, r, httpx.Err(409, "exists", "group name taken"))
		return
	}
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "admin.group.create", id, map[string]any{"name": req.Name})
	httpx.JSON(w, 201, map[string]any{"id": id})
}

func (s *Service) addGroupMember(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	gid, uid := chi.URLParam(r, "gid"), chi.URLParam(r, "uid")
	if _, err := s.db.ExecContext(r.Context(), `INSERT OR IGNORE INTO group_members(group_id, user_id) VALUES (?,?)`, gid, uid); err != nil {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "admin.group.add", gid, map[string]any{"user": uid})
	w.WriteHeader(204)
}

func (s *Service) removeGroupMember(w http.ResponseWriter, r *http.Request) {
	p := auth.From(r.Context())
	gid, uid := chi.URLParam(r, "gid"), chi.URLParam(r, "uid")
	s.db.ExecContext(r.Context(), `DELETE FROM group_members WHERE group_id = ? AND user_id = ?`, gid, uid)
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "admin.group.remove", gid, map[string]any{"user": uid})
	w.WriteHeader(204)
}

func (s *Service) listGroups(w http.ResponseWriter, r *http.Request) {
	if auth.From(r.Context()).Role == auth.RoleGuest {
		httpx.Fail(w, r, httpx.ErrForbidden)
		return
	}
	rows, err := s.db.QueryContext(r.Context(), `SELECT g.id, g.name, u.id, u.email, u.public_box_key FROM groups g
		LEFT JOIN group_members gm ON gm.group_id = g.id LEFT JOIN users u ON u.id = gm.user_id AND u.status = 'active' ORDER BY g.name`)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	type member struct {
		ID           string      `json:"id"`
		Email        string      `json:"email"`
		PublicBoxKey httpx.Bytes `json:"publicBoxKey"`
	}
	type group struct {
		ID      string   `json:"id"`
		Name    string   `json:"name"`
		Members []member `json:"members"`
	}
	var out []*group
	idx := map[string]*group{}
	for rows.Next() {
		var gid, name string
		var uid, email sql.NullString
		var key []byte
		if err := rows.Scan(&gid, &name, &uid, &email, &key); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		g := idx[gid]
		if g == nil {
			g = &group{ID: gid, Name: name, Members: []member{}}
			idx[gid] = g
			out = append(out, g)
		}
		if uid.Valid {
			g.Members = append(g.Members, member{uid.String, email.String, key})
		}
	}
	if out == nil {
		out = []*group{}
	}
	httpx.JSON(w, 200, map[string]any{"groups": out})
}

func hexID() string {
	const h = "0123456789abcdef"
	b := keys.Random(16)
	out := make([]byte, 32)
	for i, c := range b {
		out[i*2], out[i*2+1] = h[c>>4], h[c&15]
	}
	return string(out)
}
