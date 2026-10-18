// Package ops provides health checks, Prometheus metrics and alerting.
// Alerts go to a webhook (VNAS_ALERT_WEBHOOK) — e.g. a self-hosted ntfy or
// Gotify topic, Matrix hook, or Alertmanager — so no paid service is needed.
package ops

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Ops struct {
	db       *sql.DB
	blobRoot string
	webhook  string

	reqs     sync.Map // "class" -> *atomic.Int64
	actions  sync.Map // action -> *atomic.Int64
	mu       sync.Mutex
	failures []time.Time            // recent login failures (global)
	perUser  map[string][]time.Time // recent login failures per account
	lastSent map[string]time.Time   // alert de-duplication
	client   *http.Client
}

func New(d *sql.DB, blobRoot string) *Ops {
	return &Ops{db: d, blobRoot: blobRoot, webhook: os.Getenv("VNAS_ALERT_WEBHOOK"),
		perUser: map[string][]time.Time{}, lastSent: map[string]time.Time{}, client: &http.Client{Timeout: 10 * time.Second}}
}

func counter(m *sync.Map, k string) *atomic.Int64 {
	v, _ := m.LoadOrStore(k, new(atomic.Int64))
	return v.(*atomic.Int64)
}

// Middleware counts responses by status class.
func (o *Ops) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(sw, r)
		counter(&o.reqs, fmt.Sprintf("%dxx", sw.status/100)).Add(1)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(c int) { s.status = c; s.ResponseWriter.WriteHeader(c) }
func (s *statusWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// OnAudit is wired to audit.Log.OnRecord.
func (o *Ops) OnAudit(action, user string, writeErr error) {
	counter(&o.actions, action).Add(1)
	if writeErr != nil {
		o.Alert("audit_write_failed", "critical", "Audit log write failed: "+writeErr.Error())
	}
	if action != "auth.login.fail" && action != "auth.mfa.fail" && action != "auth.recovery.fail" {
		return
	}
	now := time.Now()
	o.mu.Lock()
	o.failures = prune(append(o.failures, now), now.Add(-10*time.Minute))
	global := len(o.failures)
	n := 0
	if user != "" {
		o.perUser[user] = prune(append(o.perUser[user], now), now.Add(-10*time.Minute))
		n = len(o.perUser[user])
	}
	o.mu.Unlock()
	if global >= 25 {
		o.Alert("login_fail_burst", "warning", fmt.Sprintf("%d failed sign-ins in 10 minutes across all accounts — possible password spraying", global))
	}
	if n >= 5 {
		o.Alert("login_fail_user:"+user, "warning", fmt.Sprintf("Account %s: %d failed sign-in/MFA attempts in 10 minutes (account auto-locks)", user, n))
	}
}

func prune(ts []time.Time, cutoff time.Time) []time.Time {
	i := sort.Search(len(ts), func(i int) bool { return ts[i].After(cutoff) })
	return ts[i:]
}

// Alert posts to the webhook at most once per key per hour.
func (o *Ops) Alert(key, severity, msg string) {
	slog.Warn("ALERT", "key", key, "severity", severity, "msg", msg)
	if o.webhook == "" {
		return
	}
	o.mu.Lock()
	if time.Since(o.lastSent[key]) < time.Hour {
		o.mu.Unlock()
		return
	}
	o.lastSent[key] = time.Now()
	o.mu.Unlock()
	go func() {
		body, _ := json.Marshal(map[string]string{"title": "vNAS " + severity, "message": msg, "severity": severity, "key": key})
		resp, err := o.client.Post(o.webhook, "application/json", bytes.NewReader(body))
		if err != nil {
			slog.Error("alert webhook", "err", err)
			return
		}
		resp.Body.Close()
	}()
}

// WatchCapacity alerts when the blob volume drops below 10% / 5% free.
func (o *Ops) WatchCapacity(ctx context.Context) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		if free, total, err := diskUsage(o.blobRoot); err == nil && total > 0 {
			pct := float64(free) / float64(total) * 100
			switch {
			case pct < 5:
				o.Alert("disk_critical", "critical", fmt.Sprintf("Storage almost full: %.1f%% free (%d GiB)", pct, free>>30))
			case pct < 10:
				o.Alert("disk_low", "warning", fmt.Sprintf("Storage low: %.1f%% free (%d GiB)", pct, free>>30))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (o *Ops) Healthz(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) }

func (o *Ops) Readyz(w http.ResponseWriter, r *http.Request) {
	problems := []string{}
	if err := o.db.PingContext(r.Context()); err != nil {
		problems = append(problems, "db: "+err.Error())
	}
	probe := filepath.Join(o.blobRoot, ".probe")
	if err := os.WriteFile(probe, []byte("x"), 0o600); err != nil {
		problems = append(problems, "storage not writable")
	} else {
		os.Remove(probe)
	}
	if len(problems) > 0 {
		w.WriteHeader(503)
		w.Write([]byte(strings.Join(problems, "\n")))
		return
	}
	w.Write([]byte("ready\n"))
}

// Metrics renders Prometheus text format. Serve it on an internal port or
// protect it at the proxy; it contains no user content.
func (o *Ops) Metrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintln(w, "# TYPE vnas_http_responses_total counter")
	o.reqs.Range(func(k, v any) bool {
		fmt.Fprintf(w, "vnas_http_responses_total{class=%q} %d\n", k, v.(*atomic.Int64).Load())
		return true
	})
	fmt.Fprintln(w, "# TYPE vnas_audit_events_total counter")
	o.actions.Range(func(k, v any) bool {
		fmt.Fprintf(w, "vnas_audit_events_total{action=%q} %d\n", k, v.(*atomic.Int64).Load())
		return true
	})
	var users, stored int64
	o.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM users`).Scan(&users)
	o.db.QueryRowContext(r.Context(), `SELECT COALESCE(SUM(size_bytes),0) FROM chunks`).Scan(&stored)
	fmt.Fprintf(w, "# TYPE vnas_users gauge\nvnas_users %d\n", users)
	fmt.Fprintf(w, "# TYPE vnas_stored_bytes gauge\nvnas_stored_bytes %d\n", stored)
	if free, total, err := diskUsage(o.blobRoot); err == nil {
		fmt.Fprintf(w, "# TYPE vnas_disk_free_bytes gauge\nvnas_disk_free_bytes %d\n", free)
		fmt.Fprintf(w, "# TYPE vnas_disk_total_bytes gauge\nvnas_disk_total_bytes %d\n", total)
	}
}

func (o *Ops) DiskUsage() (free, total uint64, err error) { return diskUsage(o.blobRoot) }
