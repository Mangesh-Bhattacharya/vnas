// vnasd is the vNAS server: one static binary, configured by environment.
//
//	vnasd                 run the server (default)
//	vnasd audit-verify    check the audit log hash chain and signatures
//	vnasd invite [role]   print a one-time sign-up code (works offline, e.g. over SSH)
//	vnasd backup-db FILE  write a consistent online snapshot of the database
//	vnasd healthcheck     exit 0 if the local server answers /healthz
//	vnasd version
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"database/sql"
	"encoding/base32"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/vnas/vnas/server/internal/admin"
	"github.com/vnas/vnas/server/internal/audit"
	"github.com/vnas/vnas/server/internal/auth"
	"github.com/vnas/vnas/server/internal/config"
	"github.com/vnas/vnas/server/internal/content"
	"github.com/vnas/vnas/server/internal/db"
	"github.com/vnas/vnas/server/internal/keys"
	"github.com/vnas/vnas/server/internal/ops"
	"github.com/vnas/vnas/server/internal/server"
	"github.com/vnas/vnas/server/internal/storage"
)

var version = "dev" // set with -ldflags "-X main.version=v1.2.3"

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve()
	case "audit-verify":
		err = auditVerify()
	case "invite":
		role := "user"
		if len(os.Args) > 2 {
			role = os.Args[2]
		}
		err = invite(role)
	case "version":
		fmt.Println(version)
	case "healthcheck": // for container HEALTHCHECK (distroless has no curl)
		err = healthcheck()
	case "backup-db":
		if len(os.Args) < 3 {
			err = errors.New("usage: vnasd backup-db <output-file>")
		} else {
			err = backupDB(os.Args[2])
		}
	default:
		err = fmt.Errorf("unknown command %q", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func open() (*config.Config, *keys.Server, *audit.Log, *sql.DB, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, nil, nil, nil, err
	}
	k, err := keys.LoadOrCreate(cfg.DataDir)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	d, err := db.Open(cfg.DBPath)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return cfg, k, audit.New(d, k.AuditKey), d, nil
}

func serve() error {
	cfg, k, al, d, err := open()
	if err != nil {
		return err
	}
	defer d.Close()
	trusted, err := server.ParseCIDRs(cfg.TrustedProxies)
	if err != nil {
		return fmt.Errorf("VNAS_TRUSTED_PROXIES: %w", err)
	}
	blobs, err := storage.NewLocal(cfg.BlobDir)
	if err != nil {
		return err
	}
	o := ops.New(d, blobs.Root())
	al.OnRecord = o.OnAudit
	contentSvc := content.NewService(d, cfg, blobs, al, trusted)
	h := server.New(server.Deps{
		Cfg: cfg, Trusted: trusted, Ops: o,
		Auth:    auth.NewService(d, cfg, k, al, trusted),
		Content: contentSvc,
		Admin:   admin.NewService(d, k, al, o),
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go contentSvc.RunMaintenance(ctx)
	go o.WatchCapacity(ctx)

	if addr := os.Getenv("VNAS_METRICS_ADDR"); addr != "" { // keep metrics off the public listener
		mux := http.NewServeMux()
		mux.HandleFunc("/metrics", o.Metrics)
		ms := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute}
		go func() {
			if err := ms.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				slog.Error("metrics listener", "err", err)
			}
		}()
		defer ms.Close()
	}

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    32 << 10,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
	errc := make(chan error, 1)
	go func() {
		slog.Info("vnasd listening", "addr", cfg.Addr, "version", version, "tls", cfg.TLSCert != "", "signup", cfg.SignupMode)
		if cfg.TLSCert != "" {
			errc <- srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		slog.Info("shutting down")
		sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return srv.Shutdown(sctx)
	}
	return nil
}

func healthcheck() error {
	addr := os.Getenv("VNAS_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	if addr[0] == ':' {
		addr = "127.0.0.1" + addr
	}
	scheme := "http"
	if os.Getenv("VNAS_TLS_CERT") != "" {
		scheme = "https"
	}
	// Loopback self-check only: the cert names the public host, not 127.0.0.1, and only the status is read.
	c := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}}} // #nosec G402
	res, err := c.Get(scheme + "://" + addr + "/healthz")                                                                                                         // #nosec G704 -- addr is the operator's VNAS_ADDR, not request input
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("status %d", res.StatusCode)
	}
	return nil
}

// backupDB uses VACUUM INTO: a transactionally consistent copy while the server keeps running.
func backupDB(out string) error {
	_, _, _, d, err := open()
	if err != nil {
		return err
	}
	defer d.Close()
	// The snapshot carries the same secrets as the live database. Create it
	// 0600 with O_EXCL (no clobbering, no stat-then-create race); VACUUM INTO
	// accepts an existing empty file and keeps its mode.
	if strings.ContainsAny(out, "?#") {
		return fmt.Errorf("invalid output path %q", out)
	}
	f, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, db.FileMode) // #nosec G304 G703 -- out is the operator's own CLI argument
	if err != nil {
		return err
	}
	f.Close()
	if _, err := d.Exec(`VACUUM INTO ?`, out); err != nil {
		os.Remove(out) // #nosec G703 -- same operator CLI argument; removes the empty file we just created
		return err
	}
	fmt.Println("database snapshot written to", out)
	return nil
}

func auditVerify() error {
	_, k, _, d, err := open()
	if err != nil {
		return err
	}
	defer d.Close()
	n, err := audit.Verify(context.Background(), d, k.AuditKey.Public().(ed25519.PublicKey))
	if err != nil {
		return fmt.Errorf("audit log INVALID after %d good rows: %w", n, err)
	}
	seq, head, err := audit.Head(context.Background(), d)
	if err != nil {
		return err
	}
	fmt.Printf("audit log OK: %d rows verified\nhead: seq=%d hash=%x  (record this off-box to detect future rollbacks)\n", n, seq, head)
	return nil
}

func invite(role string) error {
	_, k, al, d, err := open()
	if err != nil {
		return err
	}
	defer d.Close()
	code := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(keys.Random(15))
	exp := time.Now().Add(72 * time.Hour).Unix()
	var adminID string
	if err := d.QueryRow(`SELECT id FROM users WHERE role = 'admin' ORDER BY created_at LIMIT 1`).Scan(&adminID); err != nil {
		return errors.New("no admin exists yet — the first sign-up becomes admin, no invite needed")
	}
	if _, err := d.Exec(`INSERT INTO invites(code_hash, role, created_by, expires_at) VALUES (?,?,?,?)`, k.MAC("invite", []byte(code)), role, adminID, exp); err != nil {
		return err
	}
	al.Record(context.Background(), adminID, "", "admin.invite.create", "", map[string]any{"role": role, "via": "cli"})
	fmt.Printf("invite code (role=%s, valid 72h): %s\n", role, code)
	return nil
}
