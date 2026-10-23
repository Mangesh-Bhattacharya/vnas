// Package server wires services into one HTTP handler.
package server

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/vnas/vnas/server/internal/admin"
	"github.com/vnas/vnas/server/internal/auth"
	"github.com/vnas/vnas/server/internal/config"
	"github.com/vnas/vnas/server/internal/content"
	"github.com/vnas/vnas/server/internal/httpx"
	"github.com/vnas/vnas/server/internal/ops"
)

type Deps struct {
	Cfg     *config.Config
	Trusted []*net.IPNet
	Auth    *auth.Service
	Content *content.Service
	Admin   *admin.Service
	Ops     *ops.Ops
}

func New(d Deps) http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(d.Ops.Middleware)
	r.Use(httpx.WithIP(d.Trusted))
	r.Use(httpx.SecurityHeaders(strings.HasPrefix(d.Cfg.PublicURL, "https://")))
	r.Use(httpx.OriginCheck(d.Cfg.PublicURL))

	r.Get("/healthz", d.Ops.Healthz)
	r.Get("/readyz", d.Ops.Readyz)

	general := httpx.NewLimiter(1200, 300) // per-IP ceiling for authenticated traffic (sync is chatty)
	r.Route("/api/v1", func(api chi.Router) {
		api.Use(httpx.BodyLimit(d.Cfg.MaxChunkBytes + 64<<10))
		api.Route("/auth", d.Auth.Routes)
		api.Route("/public", d.Content.PublicRoutes)
		api.Route("/intake", d.Content.IntakeRoutes)
		api.Group(func(g chi.Router) {
			g.Use(httpx.RateLimit(general, d.Trusted))
			g.Use(d.Auth.Middleware(true))
			d.Auth.AuthedRoutes(g)
			d.Content.Routes(g)
			d.Admin.GroupRoutes(g)
			g.Route("/admin", func(a chi.Router) {
				a.Use(auth.RequireRole(auth.RoleAdmin))
				d.Admin.Routes(a)
			})
		})
	})

	if d.Cfg.WebDir != "" {
		r.Handle("/*", spa(d.Cfg.WebDir))
	}
	return r
}

// spa serves the built web client, falling back to index.html for client routes (incl. /s/<token> and /intake/<token>).
func spa(dir string) http.Handler {
	fs := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := filepath.Join(dir, filepath.FromSlash(filepath.Clean("/"+r.URL.Path)))
		if st, err := os.Stat(p); err != nil || st.IsDir() { // #nosec G703 -- Clean("/"+path) cannot escape dir
			http.ServeFile(w, r, filepath.Join(dir, "index.html"))
			return
		}
		fs.ServeHTTP(w, r)
	})
}

// ParseCIDRs parses VNAS_TRUSTED_PROXIES.
func ParseCIDRs(list []string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, c := range list {
		if !strings.Contains(c, "/") {
			if strings.Contains(c, ":") {
				c += "/128"
			} else {
				c += "/32"
			}
		}
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}
