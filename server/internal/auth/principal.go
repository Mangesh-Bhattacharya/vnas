package auth

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"net/http"
	"strings"
	"time"

	"github.com/vnas/vnas/server/internal/httpx"
)

type Role string

const (
	RoleAdmin    Role = "admin"
	RoleUser     Role = "user"
	RoleReadOnly Role = "readonly"
	RoleGuest    Role = "guest"
)

// Principal is the authenticated caller.
type Principal struct {
	UserID    string
	Role      Role
	DeviceID  string
	MFAOK     bool
	tokenHash []byte
}

// CanWrite: read-only accounts may never mutate content, regardless of space role.
func (p *Principal) CanWrite() bool {
	return p.Role == RoleAdmin || p.Role == RoleUser || p.Role == RoleGuest
}

// CanCreateSpaces: guests only see what is shared with them.
func (p *Principal) CanCreateSpaces() bool { return p.Role == RoleAdmin || p.Role == RoleUser }

type ctxKey struct{}

func From(ctx context.Context) *Principal {
	p, _ := ctx.Value(ctxKey{}).(*Principal)
	return p
}

func hashToken(tok string) []byte {
	h := sha256.Sum256([]byte(tok))
	return h[:]
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// Middleware resolves the bearer token. requireMFA=false is used only by the
// MFA-verify endpoint, which accepts a half-authenticated session.
func (s *Service) Middleware(requireMFA bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok := bearer(r)
			if tok == "" {
				httpx.Fail(w, r, httpx.ErrUnauthorized)
				return
			}
			th := hashToken(tok)
			now := time.Now().Unix()
			var p Principal
			var dev sql.NullString
			var mfa int
			var lastSeen int64
			var status string
			err := s.db.QueryRowContext(r.Context(), `
				SELECT s.user_id, u.role, u.status, s.device_id, s.mfa_ok, s.last_seen_at
				FROM sessions s JOIN users u ON u.id = s.user_id
				LEFT JOIN devices d ON d.id = s.device_id
				WHERE s.token_hash = ? AND s.expires_at > ? AND d.revoked_at IS NULL`, th, now).
				Scan(&p.UserID, &p.Role, &status, &dev, &mfa, &lastSeen)
			if err != nil || status != "active" || now-lastSeen > int64(s.cfg.SessionIdle.Seconds()) {
				httpx.Fail(w, r, httpx.ErrUnauthorized)
				return
			}
			p.DeviceID, p.MFAOK, p.tokenHash = dev.String, mfa == 1, th
			if requireMFA && !p.MFAOK {
				httpx.Fail(w, r, httpx.Err(401, "mfa_required", "complete MFA first"))
				return
			}
			if now-lastSeen > 60 { // throttle last-seen writes
				s.db.ExecContext(r.Context(), `UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?`, now, th)
				if p.DeviceID != "" {
					s.db.ExecContext(r.Context(), `UPDATE devices SET last_seen_at = ? WHERE id = ?`, now, p.DeviceID)
				}
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, &p)))
		})
	}
}

// RequireRole gates admin endpoints.
func RequireRole(roles ...Role) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := From(r.Context())
			for _, role := range roles {
				if p != nil && p.Role == role {
					next.ServeHTTP(w, r)
					return
				}
			}
			httpx.Fail(w, r, httpx.ErrForbidden)
		})
	}
}
