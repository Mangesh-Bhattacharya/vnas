// Package config loads server configuration from environment variables.
// No secret is ever read from the config itself: key material lives in
// files under DataDir (created 0600 on first start) or is injected by the
// platform's secret store as a file path.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type SignupMode string

const (
	SignupClosed SignupMode = "closed" // only the very first (bootstrap) admin may sign up
	SignupInvite SignupMode = "invite" // an admin-issued invite code is required
	SignupOpen   SignupMode = "open"   // anyone who can reach the server (not recommended on the internet)
)

type Config struct {
	Addr           string // listen address, e.g. ":8443"
	PublicURL      string // e.g. "https://nas.example.org" — used for Origin checks and share links
	DataDir        string // root for db, blobs, keys
	DBPath         string // SQLite database file
	BlobDir        string // local blob store root
	TLSCert        string // optional; leave empty when behind a TLS-terminating proxy
	TLSKey         string
	TrustedProxies []string // CIDRs whose X-Forwarded-For is honored
	SignupMode     SignupMode
	MaxChunkBytes  int64         // ciphertext chunk size cap
	MaxInlineBytes int64         // cap for inline encrypted payloads (notes, secrets)
	DefaultQuota   int64         // bytes per user, 0 = unlimited
	SessionTTL     time.Duration // absolute session lifetime
	SessionIdle    time.Duration // idle timeout
	TrashRetention time.Duration // auto-purge trashed items after this
	VersionsToKeep int           // per file, older versions are pruned
	WebDir         string        // optional: serve the built web client from here
	AuthRatePerMin int           // per-IP and per-account limit on login/signup/MFA attempts

	IntakeRatePerMin                int           // per-IP limit on the anonymous intake-link write surface
	IntakeLinkRatePerMin            int           // per-link limit, so one leaked link can't be hammered via IP rotation
	IntakeMaxTTL                    time.Duration // ceiling an intake link's expiresAt is clamped to
	IntakeMaxSubmissionBytesCeiling int64         // ceiling a link's maxSubmissionBytes is clamped to
	IntakeMaxFilesPerSubmission     int           // fixed per-submission file-count cap (not link-configurable)
}

func Load() (*Config, error) {
	data := env("VNAS_DATA_DIR", "./data")
	c := &Config{
		Addr:           env("VNAS_ADDR", "127.0.0.1:8080"),
		PublicURL:      strings.TrimRight(env("VNAS_PUBLIC_URL", "http://localhost:8080"), "/"),
		DataDir:        data,
		DBPath:         env("VNAS_DB_PATH", filepath.Join(data, "vnas.db")),
		BlobDir:        env("VNAS_BLOB_DIR", filepath.Join(data, "blobs")),
		TLSCert:        os.Getenv("VNAS_TLS_CERT"),
		TLSKey:         os.Getenv("VNAS_TLS_KEY"),
		TrustedProxies: splitList(os.Getenv("VNAS_TRUSTED_PROXIES")),
		SignupMode:     SignupMode(env("VNAS_SIGNUP_MODE", string(SignupInvite))),
		MaxChunkBytes:  envInt("VNAS_MAX_CHUNK_BYTES", 4<<20+4096),
		MaxInlineBytes: envInt("VNAS_MAX_INLINE_BYTES", 1<<20),
		DefaultQuota:   envInt("VNAS_DEFAULT_QUOTA_BYTES", 0),
		SessionTTL:     envDur("VNAS_SESSION_TTL", 30*24*time.Hour),
		SessionIdle:    envDur("VNAS_SESSION_IDLE", 14*24*time.Hour),
		TrashRetention: envDur("VNAS_TRASH_RETENTION", 30*24*time.Hour),
		VersionsToKeep: int(envInt("VNAS_VERSIONS_TO_KEEP", 50)),
		WebDir:         os.Getenv("VNAS_WEB_DIR"),
		AuthRatePerMin: int(envInt("VNAS_AUTH_RATE_PER_MIN", 10)),

		IntakeRatePerMin:                int(envInt("VNAS_INTAKE_RATE_PER_MIN", 20)),
		IntakeLinkRatePerMin:            int(envInt("VNAS_INTAKE_LINK_RATE_PER_MIN", 10)),
		IntakeMaxTTL:                    envDur("VNAS_INTAKE_MAX_TTL", 30*24*time.Hour),
		IntakeMaxSubmissionBytesCeiling: envInt("VNAS_INTAKE_MAX_SUBMISSION_BYTES", 50<<20),
		IntakeMaxFilesPerSubmission:     int(envInt("VNAS_INTAKE_MAX_FILES", 20)),
	}
	switch c.SignupMode {
	case SignupClosed, SignupInvite, SignupOpen:
	default:
		return nil, fmt.Errorf("VNAS_SIGNUP_MODE must be closed|invite|open, got %q", c.SignupMode)
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return nil, fmt.Errorf("set both VNAS_TLS_CERT and VNAS_TLS_KEY, or neither")
	}
	if !strings.HasPrefix(c.PublicURL, "https://") && !isLoopback(c.Addr) {
		fmt.Fprintln(os.Stderr, "WARNING: VNAS_PUBLIC_URL is not https and the server listens on a non-loopback address. Put it behind TLS.")
	}
	return c, nil
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int64) int64 {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return n
		}
	}
	return def
}

func envDur(k string, def time.Duration) time.Duration {
	if v := os.Getenv(k); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func isLoopback(addr string) bool {
	return strings.HasPrefix(addr, "127.0.0.1:") || strings.HasPrefix(addr, "localhost:") || strings.HasPrefix(addr, "[::1]:")
}
