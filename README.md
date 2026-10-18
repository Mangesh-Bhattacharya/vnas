# vNAS — a private, end-to-end encrypted virtual NAS

Self-hosted file storage, notes, password vault and structured records, with offline-first
clients for Windows, macOS, Linux, iOS, Android and the web, plus an always-on AI assistant
that can run 100% locally. Free and open source: Go, TypeScript, SQLite, libsodium, Tauri, Expo, Ollama.

**Website and docs:** https://mangesh-bhattacharya.github.io/vnas-site/. It's built from `apps/site/` and `docs/`
and published by `.github/workflows/site.yml`.

**The server never sees your data.** Everything is encrypted on your device before upload
(XChaCha20-Poly1305, keys derived with Argon2id). Admins manage accounts but cannot read files,
notes or passwords. A stolen server disk, a malicious host, or a leaked backup reveals only ciphertext.

```
 Phone / Desktop / Browser                     Your server (home box, VPS, NAS)
 ┌──────────────────────────────┐   HTTPS      ┌──────────────────────────────────┐
 │ UI (React / React Native)    │◄────────────►│ Caddy (auto TLS)                 │
 │ @vnas/core: crypto + sync    │  ciphertext  │ vnasd (Go, single binary)        │
 │ encrypted local cache        │    only      │  auth · RBAC · sync feed · audit │
 │ OS keystore (biometrics)     │              │  SQLite + encrypted blob store   │
 └──────────────────────────────┘              │ vnas-agent + Ollama (optional)   │
                                               └──────────────────────────────────┘
```

## Status

| Component | Path | State |
|---|---|---|
| Server `vnasd` | `server/` | Implemented; `go vet` clean; integration tests pass; cross-compiles for Linux/macOS/Windows |
| Client core (crypto, API, sync, vault hygiene) | `packages/core/` | Implemented; unit tests plus end-to-end tests against a real `vnasd` pass |
| AI library (providers, RAG, redaction) | `packages/ai/` | Implemented; unit tests pass |
| AI agent (24/7 assistant) | `apps/agent/` | Implemented; smoke-tested against `vnasd` with a stub LLM |
| Web client / PWA | `apps/web/` | Implemented; type-checks and builds |
| Desktop (Tauri v2) | `apps/desktop/` | Scaffold: keychain commands, signed updater config. Not yet compiled |
| Mobile (Expo) | `apps/mobile/` | Scaffold: biometric unlock, SQLite cache, background sync. Not yet compiled |
| Deployment | `Dockerfile`, `deploy/` | Compose + Caddy, Kubernetes, systemd, restic backups. Not yet run |
| CI/CD | `.github/` | Tests, govulncheck, gosec, OSV, Trivy, Semgrep, cosign-signed releases |

## Quick start (development)

```bash
# prerequisites: Go 1.26+, Node 22+
npm ci
npm run build                          # core, ai, web
cd server && go test ./... && go build -o ../vnasd ./cmd/vnasd && cd ..
VNAS_WEB_DIR=apps/web/dist ./vnasd     # http://127.0.0.1:8080 — the first sign-up becomes admin
```

Run the full end-to-end suite:

```bash
VNAS_DATA_DIR=$(mktemp -d) VNAS_SIGNUP_MODE=open VNAS_AUTH_RATE_PER_MIN=1000 ./vnasd &
VNAS_E2E_URL=http://127.0.0.1:8080 npm test
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md): components, data model, stack choices
- [Security](docs/SECURITY.md): threat model, cryptography, controls mapped to threats
- [API](docs/API.md): REST endpoints and schemas
- [Sync & offline](docs/SYNC.md): delta sync, outbox, conflict rules
- [AI assistant](docs/AI.md): privacy model, providers, deployment
- [Deployment](docs/DEPLOYMENT.md): production setup, updates, building installers and apps
- [Operator manual](docs/OPERATOR_MANUAL.md): plain-language guide for non-experts
- [Roadmap](docs/ROADMAP.md): phases from MVP to advanced features

## License

AGPL-3.0-or-later. Anyone who runs a modified version as a service must share their changes,
which keeps the security community able to audit what runs.
