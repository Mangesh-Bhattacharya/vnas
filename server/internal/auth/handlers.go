// Package auth implements zero-knowledge account auth.
//
// The password never leaves the client. The client runs Argon2id(password,
// kdf_salt) and splits the result into an auth key (sent here) and a wrap key
// (never sent; it unwraps the account master key). The server stores only
// Argon2id(auth key) — see docs/SECURITY.md §2.
package auth

import (
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/argon2"

	"github.com/vnas/vnas/server/internal/audit"
	"github.com/vnas/vnas/server/internal/config"
	"github.com/vnas/vnas/server/internal/db"
	"github.com/vnas/vnas/server/internal/httpx"
	"github.com/vnas/vnas/server/internal/keys"
)

type Service struct {
	db      *sql.DB
	cfg     *config.Config
	keys    *keys.Server
	audit   *audit.Log
	limiter *httpx.Limiter
	trusted []*net.IPNet
}

func NewService(d *sql.DB, cfg *config.Config, k *keys.Server, a *audit.Log, trusted []*net.IPNet) *Service {
	return &Service{db: d, cfg: cfg, keys: k, audit: a, limiter: httpx.NewLimiter(cfg.AuthRatePerMin, cfg.AuthRatePerMin), trusted: trusted}
}

// Client-side KDF policy. libsodium's Argon2id is single-lane, hence parallelism 1.
const (
	minMemKiB   = 64 * 1024
	maxMemKiB   = 1024 * 1024
	minIter     = 3
	maxIter     = 10
	defMemKiB   = 128 * 1024
	defIter     = 3
	mfaTTL      = 5 * time.Minute
	maxFailures = 5
)

type KDF struct {
	Alg         string      `json:"alg"`
	Salt        httpx.Bytes `json:"salt"`
	MemKiB      int         `json:"memKiB"`
	Iterations  int         `json:"iterations"`
	Parallelism int         `json:"parallelism"`
}

func (k KDF) validate() error {
	if k.Alg != "argon2id" || len(k.Salt) != 16 || k.Parallelism != 1 ||
		k.MemKiB < minMemKiB || k.MemKiB > maxMemKiB || k.Iterations < minIter || k.Iterations > maxIter {
		return httpx.Err(400, "weak_kdf", "KDF parameters outside policy")
	}
	return nil
}

// Routes mounts unauthenticated endpoints (rate limited per IP).
func (s *Service) Routes(r chi.Router) {
	r.Use(httpx.RateLimit(s.limiter, s.trusted))
	r.Post("/prelogin", s.prelogin)
	r.Post("/signup", s.signup)
	r.Post("/login", s.login)
	r.Post("/recover/challenge", s.recoverChallenge)
	r.Post("/recover/reset", s.recoverReset)
	r.With(s.Middleware(false)).Post("/mfa/verify", s.mfaVerify)
}

// AuthedRoutes mounts endpoints that need a full session.
func (s *Service) AuthedRoutes(r chi.Router) {
	r.Post("/auth/logout", s.logout)
	r.Post("/auth/password", s.changePassword)
	r.Post("/auth/mfa/totp/setup", s.totpSetup)
	r.Post("/auth/mfa/totp/enable", s.totpEnable)
	r.Post("/auth/mfa/totp/disable", s.totpDisable)
	r.Get("/me", s.me)
	r.Get("/me/devices", s.listDevices)
	r.Delete("/me/devices/{id}", s.revokeDevice)
	r.Get("/users/lookup", s.lookupUser)
}

func (s *Service) hashAuthKey(authKey, salt []byte) []byte {
	// The input is already a 256-bit Argon2id output, so a light server-side
	// Argon2id is enough; it stops a leaked DB from being replayed as login.
	return argon2.IDKey(authKey, salt, 1, 19*1024, 1, 32)
}

// ---- prelogin ----

func (s *Service) prelogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	email := normEmail(req.Email)
	k := KDF{Alg: "argon2id", Parallelism: 1}
	err := s.db.QueryRowContext(r.Context(), `SELECT kdf_salt, kdf_mem_kib, kdf_iterations FROM users WHERE email = ?`, email).
		Scan(&k.Salt, &k.MemKiB, &k.Iterations)
	if errors.Is(err, sql.ErrNoRows) {
		// Unknown account: answer with a stable fake so the response does not reveal existence.
		k.Salt, k.MemKiB, k.Iterations = s.keys.MAC("fake-salt", []byte(email))[:16], defMemKiB, defIter
	} else if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{"kdf": k})
}

// ---- signup ----

type signupReq struct {
	Email              string      `json:"email"`
	InviteCode         string      `json:"inviteCode,omitempty"`
	KDF                KDF         `json:"kdf"`
	AuthKey            httpx.Bytes `json:"authKey"`
	RecoveryAuthKey    httpx.Bytes `json:"recoveryAuthKey"`
	WrappedAMK         httpx.Bytes `json:"wrappedAmk"`
	RecoveryWrappedAMK httpx.Bytes `json:"recoveryWrappedAmk"`
	PublicBoxKey       httpx.Bytes `json:"publicBoxKey"`
	PublicSignKey      httpx.Bytes `json:"publicSignKey"`
	WrappedPrivateKeys httpx.Bytes `json:"wrappedPrivateKeys"`
	Spaces             []struct {
		ID              string      `json:"id"`
		Kind            string      `json:"kind"`
		EncMeta         httpx.Bytes `json:"encMeta"`
		WrappedSpaceKey httpx.Bytes `json:"wrappedSpaceKey"`
	} `json:"spaces"`
}

func (s *Service) signup(w http.ResponseWriter, r *http.Request) {
	var req signupReq
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	email := normEmail(req.Email)
	if !strings.Contains(email, "@") || len(email) > 254 {
		httpx.Fail(w, r, httpx.Err(400, "bad_email", "invalid email"))
		return
	}
	if err := req.KDF.validate(); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if len(req.AuthKey) != 32 || len(req.RecoveryAuthKey) != 32 || len(req.PublicBoxKey) != 32 || len(req.PublicSignKey) != 32 ||
		len(req.WrappedAMK) == 0 || len(req.RecoveryWrappedAMK) == 0 || len(req.WrappedPrivateKeys) == 0 || len(req.Spaces) > 8 {
		httpx.Fail(w, r, httpx.ErrBadRequest)
		return
	}
	userID := randomID()
	now := time.Now().Unix()
	salt, rsalt := keys.Random(16), keys.Random(16)
	var role string

	err := db.Tx(r.Context(), s.db, func(tx *sql.Tx) error {
		var users int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&users); err != nil {
			return err
		}
		var invite []byte
		switch {
		case users == 0:
			role = string(RoleAdmin) // bootstrap: the first account is the administrator
		case s.cfg.SignupMode == config.SignupOpen:
			role = string(RoleUser)
		case s.cfg.SignupMode == config.SignupInvite && req.InviteCode != "":
			invite = s.keys.MAC("invite", []byte(req.InviteCode))
			err := tx.QueryRow(`SELECT role FROM invites WHERE code_hash = ? AND used_at IS NULL AND expires_at > ?`, invite, now).Scan(&role)
			if errors.Is(err, sql.ErrNoRows) {
				return httpx.Err(403, "bad_invite", "invite invalid or expired")
			}
			if err != nil {
				return err
			}
		default:
			return httpx.Err(403, "signup_closed", "sign-up requires an invite")
		}
		_, err := tx.Exec(`INSERT INTO users(id, email, role, kdf_salt, kdf_mem_kib, kdf_iterations, kdf_parallelism,
			auth_salt, auth_hash, recovery_salt, recovery_auth_hash, wrapped_amk, recovery_wrapped_amk, public_box_key, public_sign_key, wrapped_private_keys,
			quota_bytes, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			userID, email, role, []byte(req.KDF.Salt), req.KDF.MemKiB, req.KDF.Iterations, req.KDF.Parallelism,
			salt, s.hashAuthKey(req.AuthKey, salt), rsalt, s.hashAuthKey(req.RecoveryAuthKey, rsalt),
			[]byte(req.WrappedAMK), []byte(req.RecoveryWrappedAMK), []byte(req.PublicBoxKey), []byte(req.PublicSignKey), []byte(req.WrappedPrivateKeys),
			s.cfg.DefaultQuota, now, now)
		if db.IsUniqueViolation(err) {
			return httpx.Err(409, "email_taken", "an account with this email exists")
		}
		if err != nil {
			return err
		}
		if invite != nil {
			res, err := tx.Exec(`UPDATE invites SET used_by = ?, used_at = ? WHERE code_hash = ? AND used_at IS NULL`, userID, now, invite)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return httpx.Err(403, "bad_invite", "invite already used")
			}
		}
		for _, sp := range req.Spaces {
			if !httpx.ValidID(sp.ID) || !validSpaceKind(sp.Kind) {
				return httpx.ErrBadRequest
			}
			if _, err := tx.Exec(`INSERT INTO spaces(id, owner_id, kind, enc_meta, created_at) VALUES (?,?,?,?,?)`, sp.ID, userID, sp.Kind, []byte(sp.EncMeta), now); err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO space_members(space_id, user_id, role, wrapped_space_key, key_epoch, granted_by, created_at) VALUES (?,?,'owner',?,1,?,?)`,
				sp.ID, userID, []byte(sp.WrappedSpaceKey), userID, now); err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO changes(space_id, op, at) VALUES (?, 'space', ?)`, sp.ID, now); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.audit.Record(r.Context(), userID, "", "auth.signup", userID, map[string]any{"role": role})
	httpx.JSON(w, 201, map[string]any{"userId": userID, "role": role})
}

// ---- login ----

type deviceReq struct {
	ID            string      `json:"id"`
	Name          string      `json:"name"`
	Platform      string      `json:"platform"`
	PublicSignKey httpx.Bytes `json:"publicSignKey,omitempty"`
	IsAgent       bool        `json:"isAgent,omitempty"`
}

func (s *Service) login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email   string      `json:"email"`
		AuthKey httpx.Bytes `json:"authKey"`
		Device  deviceReq   `json:"device"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	email := normEmail(req.Email)
	if !s.limiter.Allow("acct:" + email) {
		httpx.Fail(w, r, httpx.ErrRateLimited)
		return
	}
	var userID, status string
	var salt, hash []byte
	var failures int
	var lockedUntil int64
	var totpEnabled bool
	err := s.db.QueryRowContext(r.Context(), `SELECT id, status, auth_salt, auth_hash, failed_logins, locked_until, totp_secret_enc IS NOT NULL FROM users WHERE email = ?`, email).
		Scan(&userID, &status, &salt, &hash, &failures, &lockedUntil, &totpEnabled)
	now := time.Now().Unix()
	badCreds := httpx.Err(401, "bad_credentials", "email or password is incorrect")
	if errors.Is(err, sql.ErrNoRows) {
		s.hashAuthKey(req.AuthKey, keys.Random(16)) // equalize timing with the found-user path
		s.audit.Record(r.Context(), "", "", "auth.login.fail", "", map[string]any{"reason": "unknown_user"})
		httpx.Fail(w, r, badCreds)
		return
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if lockedUntil > now {
		httpx.Fail(w, r, httpx.Err(423, "locked", "account temporarily locked after failed attempts"))
		return
	}
	if subtle.ConstantTimeCompare(s.hashAuthKey(req.AuthKey, salt), hash) != 1 {
		failures++
		lock := int64(0)
		if failures >= maxFailures {
			lock = now + min(int64(60)<<(failures-maxFailures), 3600) // exponential backoff, capped at 1h
		}
		s.db.ExecContext(r.Context(), `UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?`, failures, lock, userID)
		s.audit.Record(r.Context(), userID, "", "auth.login.fail", userID, map[string]any{"failures": failures})
		httpx.Fail(w, r, badCreds)
		return
	}
	if status != "active" {
		httpx.Fail(w, r, httpx.Err(403, "disabled", "account disabled"))
		return
	}
	s.db.ExecContext(r.Context(), `UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?`, userID)

	devID, err := s.upsertDevice(r, userID, req.Device)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if totpEnabled {
		tok, err := s.newSession(r, userID, devID, false, mfaTTL)
		if err != nil {
			httpx.Fail(w, r, err)
			return
		}
		httpx.JSON(w, 200, map[string]any{"mfaRequired": true, "mfaToken": tok, "methods": []string{"totp", "recovery_code"}})
		return
	}
	s.completeLogin(w, r, userID, devID)
}

func (s *Service) completeLogin(w http.ResponseWriter, r *http.Request, userID, devID string) {
	tok, err := s.newSession(r, userID, devID, true, s.cfg.SessionTTL)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var role string
	var wrappedAMK, wrappedPriv, pubBox, pubSign []byte
	if err := s.db.QueryRowContext(r.Context(), `SELECT role, wrapped_amk, wrapped_private_keys, public_box_key, public_sign_key FROM users WHERE id = ?`, userID).
		Scan(&role, &wrappedAMK, &wrappedPriv, &pubBox, &pubSign); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.audit.Record(r.Context(), userID, devID, "auth.login.ok", userID, nil)
	// Wrapped keys are released only after every factor passed. They are
	// useless without the password-derived wrap key, but there is no reason to hand them out early.
	httpx.JSON(w, 200, map[string]any{
		"token": tok, "userId": userID, "deviceId": devID, "role": role,
		"keys": map[string]any{
			"wrappedAmk": httpx.Bytes(wrappedAMK), "wrappedPrivateKeys": httpx.Bytes(wrappedPriv),
			"publicBoxKey": httpx.Bytes(pubBox), "publicSignKey": httpx.Bytes(pubSign),
		},
	})
}

func (s *Service) upsertDevice(r *http.Request, userID string, d deviceReq) (string, error) {
	if !httpx.ValidID(d.ID) || d.Name == "" || len(d.Name) > 100 || len(d.Platform) > 32 {
		return "", httpx.Err(400, "bad_device", "device id/name required")
	}
	now := time.Now().Unix()
	var owner string
	var revoked sql.NullInt64
	err := s.db.QueryRowContext(r.Context(), `SELECT user_id, revoked_at FROM devices WHERE id = ?`, d.ID).Scan(&owner, &revoked)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_, err = s.db.ExecContext(r.Context(), `INSERT INTO devices(id, user_id, name, platform, public_sign_key, is_agent, created_at, last_seen_at) VALUES (?,?,?,?,?,?,?,?)`,
			d.ID, userID, d.Name, d.Platform, []byte(d.PublicSignKey), boolInt(d.IsAgent), now, now)
		if err == nil {
			s.audit.Record(r.Context(), userID, d.ID, "device.enroll", d.ID, map[string]any{"name": d.Name, "platform": d.Platform, "agent": d.IsAgent})
		}
		return d.ID, err
	case err != nil:
		return "", err
	case owner != userID:
		return "", httpx.Err(409, "device_conflict", "device id belongs to another account")
	case revoked.Valid:
		return "", httpx.Err(403, "device_revoked", "this device was revoked; reinstall to enroll again")
	}
	return d.ID, nil
}

func (s *Service) newSession(r *http.Request, userID, devID string, mfaOK bool, ttl time.Duration) (string, error) {
	tok := "vnas_" + base64.RawURLEncoding.EncodeToString(keys.Random(32))
	now := time.Now().Unix()
	ua := r.UserAgent()
	if len(ua) > 200 {
		ua = ua[:200]
	}
	_, err := s.db.ExecContext(r.Context(), `INSERT INTO sessions(token_hash, user_id, device_id, mfa_ok, created_at, last_seen_at, expires_at, ip, user_agent) VALUES (?,?,?,?,?,?,?,?,?)`,
		hashToken(tok), userID, devID, boolInt(mfaOK), now, now, now+int64(ttl.Seconds()), httpx.IP(r.Context()), ua)
	return tok, err
}

// ---- MFA ----

var totpOpts = totp.ValidateOpts{Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}

// checkTOTP validates a code and rejects reuse of an already-accepted time step.
func (s *Service) checkTOTP(tx *sql.Tx, userID string, encSecret []byte, code string) (bool, error) {
	secret, err := s.keys.Open(encSecret, "totp:"+userID)
	if err != nil {
		return false, err
	}
	var last int64
	if err := tx.QueryRow(`SELECT totp_last_step FROM users WHERE id = ?`, userID).Scan(&last); err != nil {
		return false, err
	}
	now := time.Now()
	for off := -1; off <= 1; off++ {
		t := now.Add(time.Duration(off) * 30 * time.Second)
		want, err := totp.GenerateCodeCustom(string(secret), t, totpOpts)
		if err != nil {
			return false, err
		}
		step := t.Unix() / 30
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 && step > last {
			_, err := tx.Exec(`UPDATE users SET totp_last_step = ? WHERE id = ?`, step, userID)
			return err == nil, err
		}
	}
	return false, nil
}

func (s *Service) mfaVerify(w http.ResponseWriter, r *http.Request) {
	p := From(r.Context())
	var req struct {
		Code         string `json:"code,omitempty"`
		RecoveryCode string `json:"recoveryCode,omitempty"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if !s.limiter.Allow("mfa:" + p.UserID) {
		httpx.Fail(w, r, httpx.ErrRateLimited)
		return
	}
	ok, err := s.verifySecondFactor(r, p.UserID, req.Code, req.RecoveryCode)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if !ok {
		s.audit.Record(r.Context(), p.UserID, p.DeviceID, "auth.mfa.fail", p.UserID, nil)
		httpx.Fail(w, r, httpx.Err(401, "bad_mfa", "invalid code"))
		return
	}
	// Burn the half-authenticated token and issue a fresh one (no session fixation).
	s.db.ExecContext(r.Context(), `DELETE FROM sessions WHERE token_hash = ?`, p.tokenHash)
	s.completeLogin(w, r, p.UserID, p.DeviceID)
}

func (s *Service) verifySecondFactor(r *http.Request, userID, code, recovery string) (bool, error) {
	ok := false
	err := db.Tx(r.Context(), s.db, func(tx *sql.Tx) error {
		var enc []byte
		if err := tx.QueryRow(`SELECT totp_secret_enc FROM users WHERE id = ?`, userID).Scan(&enc); err != nil {
			return err
		}
		if enc == nil {
			ok = true // MFA not enabled
			return nil
		}
		if code != "" {
			var err error
			ok, err = s.checkTOTP(tx, userID, enc, code)
			return err
		}
		if recovery != "" {
			h := s.keys.MAC("mfa-recovery", []byte(strings.ToUpper(strings.TrimSpace(recovery))))
			res, err := tx.Exec(`UPDATE mfa_recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL`, time.Now().Unix(), userID, h)
			if err != nil {
				return err
			}
			n, _ := res.RowsAffected()
			ok = n == 1
		}
		return nil
	})
	return ok, err
}

func (s *Service) totpSetup(w http.ResponseWriter, r *http.Request) {
	p := From(r.Context())
	var email string
	if err := s.db.QueryRowContext(r.Context(), `SELECT email FROM users WHERE id = ?`, p.UserID).Scan(&email); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "vNAS", AccountName: email})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	enc := s.keys.Seal([]byte(key.Secret()), "totp:"+p.UserID)
	if _, err := s.db.ExecContext(r.Context(), `UPDATE users SET totp_pending_enc = ? WHERE id = ?`, enc, p.UserID); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{"secret": key.Secret(), "otpauthUrl": key.URL()})
}

func (s *Service) totpEnable(w http.ResponseWriter, r *http.Request) {
	p := From(r.Context())
	var req struct {
		Code string `json:"code"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var codes []string
	err := db.Tx(r.Context(), s.db, func(tx *sql.Tx) error {
		var pending []byte
		if err := tx.QueryRow(`SELECT totp_pending_enc FROM users WHERE id = ?`, p.UserID).Scan(&pending); err != nil {
			return err
		}
		if pending == nil {
			return httpx.Err(400, "no_pending_totp", "call setup first")
		}
		ok, err := s.checkTOTP(tx, p.UserID, pending, req.Code)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.Err(400, "bad_mfa", "code did not verify")
		}
		if _, err := tx.Exec(`UPDATE users SET totp_secret_enc = totp_pending_enc, totp_pending_enc = NULL WHERE id = ?`, p.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM mfa_recovery_codes WHERE user_id = ?`, p.UserID); err != nil {
			return err
		}
		for i := 0; i < 10; i++ {
			c := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(keys.Random(8))[:12]
			codes = append(codes, c)
			if _, err := tx.Exec(`INSERT INTO mfa_recovery_codes(user_id, code_hash) VALUES (?,?)`, p.UserID, s.keys.MAC("mfa-recovery", []byte(c))); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "auth.mfa.totp.enable", p.UserID, nil)
	httpx.JSON(w, 200, map[string]any{"recoveryCodes": codes})
}

func (s *Service) totpDisable(w http.ResponseWriter, r *http.Request) {
	p := From(r.Context())
	var req struct {
		AuthKey httpx.Bytes `json:"authKey"`
		Code    string      `json:"code"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := s.checkAuthKey(r, p.UserID, req.AuthKey); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if ok, err := s.verifySecondFactor(r, p.UserID, req.Code, ""); err != nil || !ok {
		httpx.Fail(w, r, httpx.Err(401, "bad_mfa", "invalid code"))
		return
	}
	s.db.ExecContext(r.Context(), `UPDATE users SET totp_secret_enc = NULL, totp_pending_enc = NULL WHERE id = ?`, p.UserID)
	s.db.ExecContext(r.Context(), `DELETE FROM mfa_recovery_codes WHERE user_id = ?`, p.UserID)
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "auth.mfa.totp.disable", p.UserID, nil)
	w.WriteHeader(204)
}

// ---- password change & recovery ----

func (s *Service) checkAuthKey(r *http.Request, userID string, authKey []byte) error {
	var salt, hash []byte
	if err := s.db.QueryRowContext(r.Context(), `SELECT auth_salt, auth_hash FROM users WHERE id = ?`, userID).Scan(&salt, &hash); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(s.hashAuthKey(authKey, salt), hash) != 1 {
		return httpx.Err(401, "bad_credentials", "current password is incorrect")
	}
	return nil
}

type newPasswordMaterial struct {
	NewAuthKey    httpx.Bytes `json:"newAuthKey"`
	NewKDF        KDF         `json:"newKdf"`
	NewWrappedAMK httpx.Bytes `json:"newWrappedAmk"`
}

func (m newPasswordMaterial) validate() error {
	if len(m.NewAuthKey) != 32 || len(m.NewWrappedAMK) == 0 {
		return httpx.ErrBadRequest
	}
	return m.NewKDF.validate()
}

// setPassword re-wraps the AMK only: file and vault data are untouched,
// so a password change is instant regardless of how much is stored.
func (s *Service) setPassword(r *http.Request, userID string, m newPasswordMaterial, keepSession []byte) error {
	salt := keys.Random(16)
	_, err := s.db.ExecContext(r.Context(), `UPDATE users SET auth_salt = ?, auth_hash = ?, kdf_salt = ?, kdf_mem_kib = ?, kdf_iterations = ?, wrapped_amk = ?, updated_at = ? WHERE id = ?`,
		salt, s.hashAuthKey(m.NewAuthKey, salt), []byte(m.NewKDF.Salt), m.NewKDF.MemKiB, m.NewKDF.Iterations, []byte(m.NewWrappedAMK), time.Now().Unix(), userID)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(r.Context(), `DELETE FROM sessions WHERE user_id = ? AND token_hash != ?`, userID, keepSession)
	return err
}

func (s *Service) changePassword(w http.ResponseWriter, r *http.Request) {
	p := From(r.Context())
	var req struct {
		CurrentAuthKey httpx.Bytes `json:"currentAuthKey"`
		newPasswordMaterial
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := req.validate(); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := s.checkAuthKey(r, p.UserID, req.CurrentAuthKey); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := s.setPassword(r, p.UserID, req.newPasswordMaterial, p.tokenHash); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "auth.password.change", p.UserID, nil)
	w.WriteHeader(204)
}

func (s *Service) recoverChallenge(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email           string      `json:"email"`
		RecoveryAuthKey httpx.Bytes `json:"recoveryAuthKey"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	userID, err := s.checkRecovery(r, req.Email, req.RecoveryAuthKey)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var blob []byte
	var mfa bool
	s.db.QueryRowContext(r.Context(), `SELECT recovery_wrapped_amk, totp_secret_enc IS NOT NULL FROM users WHERE id = ?`, userID).Scan(&blob, &mfa)
	httpx.JSON(w, 200, map[string]any{"recoveryWrappedAmk": httpx.Bytes(blob), "mfaRequired": mfa})
}

func (s *Service) recoverReset(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email           string      `json:"email"`
		RecoveryAuthKey httpx.Bytes `json:"recoveryAuthKey"`
		MFACode         string      `json:"mfaCode,omitempty"`
		RecoveryCode    string      `json:"mfaRecoveryCode,omitempty"`
		newPasswordMaterial
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if err := req.validate(); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	userID, err := s.checkRecovery(r, req.Email, req.RecoveryAuthKey)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if ok, err := s.verifySecondFactor(r, userID, req.MFACode, req.RecoveryCode); err != nil || !ok {
		httpx.Fail(w, r, httpx.Err(401, "bad_mfa", "MFA code required"))
		return
	}
	if err := s.setPassword(r, userID, req.newPasswordMaterial, nil); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.audit.Record(r.Context(), userID, "", "auth.recovery.reset", userID, nil)
	w.WriteHeader(204)
}

func (s *Service) checkRecovery(r *http.Request, email string, key []byte) (string, error) {
	email = normEmail(email)
	if !s.limiter.Allow("recover:" + email) {
		return "", httpx.ErrRateLimited
	}
	var userID string
	var salt, hash []byte
	err := s.db.QueryRowContext(r.Context(), `SELECT id, recovery_salt, recovery_auth_hash FROM users WHERE email = ? AND status = 'active'`, email).Scan(&userID, &salt, &hash)
	if err != nil || subtle.ConstantTimeCompare(s.hashAuthKey(key, salt), hash) != 1 {
		s.audit.Record(r.Context(), userID, "", "auth.recovery.fail", email, nil)
		return "", httpx.Err(401, "bad_recovery", "recovery key is incorrect")
	}
	return userID, nil
}

// ---- session / profile ----

func (s *Service) logout(w http.ResponseWriter, r *http.Request) {
	p := From(r.Context())
	s.db.ExecContext(r.Context(), `DELETE FROM sessions WHERE token_hash = ?`, p.tokenHash)
	w.WriteHeader(204)
}

func (s *Service) me(w http.ResponseWriter, r *http.Request) {
	p := From(r.Context())
	var email, role string
	var quota, created int64
	var mfa bool
	if err := s.db.QueryRowContext(r.Context(), `SELECT email, role, quota_bytes, created_at, totp_secret_enc IS NOT NULL FROM users WHERE id = ?`, p.UserID).
		Scan(&email, &role, &quota, &created, &mfa); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var used int64
	s.db.QueryRowContext(r.Context(), `SELECT COALESCE(SUM(c.size_bytes),0) FROM chunks c JOIN spaces sp ON sp.id = c.space_id WHERE sp.owner_id = ?`, p.UserID).Scan(&used)
	httpx.JSON(w, 200, map[string]any{"id": p.UserID, "email": email, "role": role, "mfaEnabled": mfa, "quotaBytes": quota, "usedBytes": used, "createdAt": created, "deviceId": p.DeviceID})
}

func (s *Service) listDevices(w http.ResponseWriter, r *http.Request) {
	p := From(r.Context())
	rows, err := s.db.QueryContext(r.Context(), `SELECT id, name, platform, is_agent, created_at, last_seen_at, revoked_at FROM devices WHERE user_id = ? ORDER BY last_seen_at DESC`, p.UserID)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, name, platform string
		var agent bool
		var created, seen int64
		var revoked sql.NullInt64
		if err := rows.Scan(&id, &name, &platform, &agent, &created, &seen, &revoked); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		out = append(out, map[string]any{"id": id, "name": name, "platform": platform, "isAgent": agent, "createdAt": created, "lastSeenAt": seen, "revokedAt": nullInt(revoked), "current": id == p.DeviceID})
	}
	httpx.JSON(w, 200, map[string]any{"devices": out})
}

// revokeDevice kills a lost/stolen device's sessions immediately. The client
// should then rotate keys of spaces that device could read (docs/SECURITY.md §2.5).
func (s *Service) revokeDevice(w http.ResponseWriter, r *http.Request) {
	p := From(r.Context())
	id := chi.URLParam(r, "id")
	res, err := s.db.ExecContext(r.Context(), `UPDATE devices SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL`, time.Now().Unix(), id, p.UserID)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	s.db.ExecContext(r.Context(), `DELETE FROM sessions WHERE device_id = ?`, id)
	s.audit.Record(r.Context(), p.UserID, p.DeviceID, "device.revoke", id, nil)
	w.WriteHeader(204)
}

// lookupUser returns a user's public keys so a client can share with them.
// The client must verify the fingerprint out-of-band for high-value shares
// (a malicious server could substitute keys — docs/SECURITY.md §2.4).
func (s *Service) lookupUser(w http.ResponseWriter, r *http.Request) {
	p := From(r.Context())
	if p.Role == RoleGuest {
		httpx.Fail(w, r, httpx.ErrForbidden)
		return
	}
	var id string
	var box, sign []byte
	err := s.db.QueryRowContext(r.Context(), `SELECT id, public_box_key, public_sign_key FROM users WHERE email = ? AND status = 'active'`, normEmail(r.URL.Query().Get("email"))).Scan(&id, &box, &sign)
	if err != nil {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	httpx.JSON(w, 200, map[string]any{"id": id, "publicBoxKey": httpx.Bytes(box), "publicSignKey": httpx.Bytes(sign)})
}

// ---- helpers ----

func normEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

func randomID() string { return hexs(keys.Random(16)) }

func hexs(b []byte) string {
	const h = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2], out[i*2+1] = h[c>>4], h[c&15]
	}
	return string(out)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nullInt(n sql.NullInt64) any {
	if n.Valid {
		return n.Int64
	}
	return nil
}

func validSpaceKind(k string) bool {
	return k == "drive" || k == "vault" || k == "notes" || k == "records"
}
