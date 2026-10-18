// Package httpx holds JSON helpers and the security middleware stack.
package httpx

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Bytes is []byte that travels as standard base64 in JSON (all ciphertext fields).
type Bytes []byte

func (b Bytes) MarshalJSON() ([]byte, error) {
	if b == nil {
		return []byte("null"), nil
	}
	return json.Marshal(base64.StdEncoding.EncodeToString(b))
}

func (b *Bytes) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*b = nil
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	v, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return errors.New("invalid base64")
	}
	*b = v
	return nil
}

type Error struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
	Extra   any    `json:"details,omitempty"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func Err(status int, code, msg string) *Error {
	return &Error{Status: status, Code: code, Message: msg}
}

var (
	ErrBadRequest   = Err(400, "bad_request", "malformed request")
	ErrUnauthorized = Err(401, "unauthorized", "authentication required")
	ErrForbidden    = Err(403, "forbidden", "not allowed")
	ErrNotFound     = Err(404, "not_found", "not found")
	ErrRateLimited  = Err(429, "rate_limited", "too many requests")
)

func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

// Fail writes err as a JSON error. Unknown errors become a generic 500 so
// internal details never reach the client; they are logged instead.
func Fail(w http.ResponseWriter, r *http.Request, err error) {
	var e *Error
	if errors.As(err, &e) {
		JSON(w, e.Status, e)
		return
	}
	slog.Error("internal error", "path", r.URL.Path, "err", err)
	JSON(w, 500, Err(500, "internal", "internal error"))
}

// Decode reads a JSON body (size-capped by the BodyLimit middleware) and rejects unknown fields.
func Decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return Err(400, "bad_request", "invalid JSON: "+err.Error())
	}
	return nil
}

var idRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
var chunkRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidID checks the 128-bit hex ids that clients generate.
func ValidID(s string) bool { return idRe.MatchString(s) }

// ValidChunkID checks 256-bit hex chunk ids. Strict validation also makes
// them safe to use as storage paths.
func ValidChunkID(s string) bool { return chunkRe.MatchString(s) }

// ---- middleware ----

// SecurityHeaders sets a strict baseline on every response.
func SecurityHeaders(hsts bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' blob: data:; connect-src 'self'; worker-src 'self' blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("X-Frame-Options", "DENY")
			h.Set("Referrer-Policy", "no-referrer")
			h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()")
			h.Set("Cross-Origin-Opener-Policy", "same-origin")
			h.Set("Cross-Origin-Resource-Policy", "same-origin")
			if hsts {
				h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
			}
			if strings.HasPrefix(r.URL.Path, "/api/") {
				h.Set("Cache-Control", "no-store")
			}
			next.ServeHTTP(w, r)
		})
	}
}

// BodyLimit caps request bodies.
func BodyLimit(n int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, n)
			next.ServeHTTP(w, r)
		})
	}
}

// OriginCheck blocks cross-site state-changing browser requests (CSRF).
// Native clients send no Origin header; browsers always do on POST/PUT/DELETE.
// Combined with bearer tokens (never cookies) this closes CSRF entirely.
func OriginCheck(publicURL string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
				if o := r.Header.Get("Origin"); o != "" && o != publicURL && !isAllowedAppOrigin(o) {
					Fail(w, r, Err(403, "bad_origin", "cross-origin request refused"))
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// Desktop (Tauri) and mobile webviews use fixed app origins.
func isAllowedAppOrigin(o string) bool {
	return o == "tauri://localhost" || o == "http://tauri.localhost" || o == "https://tauri.localhost"
}

// ClientIP resolves the caller's IP, honoring X-Forwarded-For only from trusted proxies.
func ClientIP(r *http.Request, trusted []*net.IPNet) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip != nil {
		for _, n := range trusted {
			if n.Contains(ip) {
				if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
					parts := strings.Split(xff, ",")
					return strings.TrimSpace(parts[len(parts)-1])
				}
			}
		}
	}
	return host
}

// Limiter is an in-memory token bucket keyed by an arbitrary string (IP, account).
type Limiter struct {
	mu      sync.Mutex
	rate    float64 // tokens per second
	burst   float64
	buckets map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

func NewLimiter(perMinute, burst int) *Limiter {
	l := &Limiter{rate: float64(perMinute) / 60, burst: float64(burst), buckets: map[string]*bucket{}}
	go l.gc()
	return l
}

func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (l *Limiter) gc() {
	for range time.Tick(10 * time.Minute) {
		l.mu.Lock()
		for k, b := range l.buckets {
			if time.Since(b.last) > 30*time.Minute {
				delete(l.buckets, k)
			}
		}
		l.mu.Unlock()
	}
}

// RateLimit applies l per client IP.
func RateLimit(l *Limiter, trusted []*net.IPNet) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !l.Allow(ClientIP(r, trusted)) {
				w.Header().Set("Retry-After", "30")
				Fail(w, r, ErrRateLimited)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

type ctxKey int

const ipKey ctxKey = 0

// WithIP stores the resolved client IP on the context for audit logging.
func WithIP(trusted []*net.IPNet) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ipKey, ClientIP(r, trusted))))
		})
	}
}

func IP(ctx context.Context) string {
	s, _ := ctx.Value(ipKey).(string)
	return s
}
