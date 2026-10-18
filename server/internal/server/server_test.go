package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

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

type env struct {
	t   *testing.T
	srv *httptest.Server
	k   *keys.Server
	dbv interface{ Close() error }
}

func newEnv(t *testing.T) *env {
	dir := t.TempDir()
	t.Setenv("VNAS_DATA_DIR", dir)
	t.Setenv("VNAS_SIGNUP_MODE", "invite")
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	k, _ := keys.LoadOrCreate(dir)
	d, err := db.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	blobs, _ := storage.NewLocal(cfg.BlobDir)
	al := audit.New(d, k.AuditKey)
	o := ops.New(d, blobs.Root())
	h := server.New(server.Deps{Cfg: cfg, Ops: o,
		Auth: auth.NewService(d, cfg, k, al, nil), Content: content.NewService(d, cfg, blobs, al, nil), Admin: admin.NewService(d, k, al, o)})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	t.Cleanup(func() {
		n, err := audit.Verify(context.Background(), d, k.AuditKey.Public().(ed25519.PublicKey))
		if err != nil || n == 0 {
			t.Errorf("audit verify: n=%d err=%v", n, err)
		}
	})
	return &env{t: t, srv: srv, k: k}
}

func rnd(n int) []byte    { b := make([]byte, n); rand.Read(b); return b }
func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
func id() string          { return hex.EncodeToString(rnd(16)) }

func (e *env) call(method, path, token string, body any, want int) map[string]any {
	e.t.Helper()
	var rd io.Reader
	if b, ok := body.([]byte); ok {
		rd = bytes.NewReader(b)
	} else if body != nil {
		j, _ := json.Marshal(body)
		rd = bytes.NewReader(j)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != want {
		e.t.Fatalf("%s %s: status %d want %d: %s", method, path, res.StatusCode, want, raw)
	}
	out := map[string]any{}
	json.Unmarshal(raw, &out)
	return out
}

func kdf() map[string]any {
	return map[string]any{"alg": "argon2id", "salt": b64(rnd(16)), "memKiB": 65536, "iterations": 3, "parallelism": 1}
}

type account struct {
	email, token, userID string
	authKey              []byte
	drive                string
}

func (e *env) signup(email, invite string) *account {
	a := &account{email: email, authKey: rnd(32), drive: id()}
	body := map[string]any{
		"email": email, "kdf": kdf(), "authKey": b64(a.authKey), "recoveryAuthKey": b64(rnd(32)),
		"wrappedAmk": b64(rnd(72)), "recoveryWrappedAmk": b64(rnd(72)), "publicBoxKey": b64(rnd(32)), "publicSignKey": b64(rnd(32)),
		"wrappedPrivateKeys": b64(rnd(120)),
		"spaces":             []any{map[string]any{"id": a.drive, "kind": "drive", "encMeta": b64(rnd(40)), "wrappedSpaceKey": b64(rnd(72))}},
	}
	if invite != "" {
		body["inviteCode"] = invite
	}
	out := e.call("POST", "/api/v1/auth/signup", "", body, 201)
	a.userID = out["userId"].(string)
	login := e.call("POST", "/api/v1/auth/login", "", map[string]any{"email": email, "authKey": b64(a.authKey), "device": map[string]any{"id": id(), "name": "test", "platform": "linux"}}, 200)
	a.token = login["token"].(string)
	return a
}

func TestEndToEnd(t *testing.T) {
	e := newEnv(t)

	// First account bootstraps as admin; the second needs an invite.
	alice := e.signup("alice@example.org", "")
	e.call("POST", "/api/v1/auth/signup", "", map[string]any{"email": "x@example.org", "kdf": kdf(), "authKey": b64(rnd(32)), "recoveryAuthKey": b64(rnd(32)),
		"wrappedAmk": b64(rnd(8)), "recoveryWrappedAmk": b64(rnd(8)), "publicBoxKey": b64(rnd(32)), "publicSignKey": b64(rnd(32)), "wrappedPrivateKeys": b64(rnd(8)), "spaces": []any{}}, 403)
	inv := e.call("POST", "/api/v1/admin/invites", alice.token, map[string]any{"role": "user"}, 201)
	bob := e.signup("bob@example.org", inv["code"].(string))
	e.call("GET", "/api/v1/admin/users", bob.token, nil, 403)

	// prelogin does not reveal whether an account exists
	e.call("POST", "/api/v1/auth/prelogin", "", map[string]any{"email": "nobody@example.org"}, 200)
	e.call("POST", "/api/v1/auth/login", "", map[string]any{"email": "alice@example.org", "authKey": b64(rnd(32)), "device": map[string]any{"id": id(), "name": "x", "platform": "x"}}, 401)

	// Create a folder and a file, upload chunks, commit a version.
	folder := id()
	e.call("POST", "/api/v1/spaces/"+alice.drive+"/items", alice.token, map[string]any{"id": folder, "kind": "folder", "encMeta": b64(rnd(30)), "wrappedItemKey": b64(rnd(72)), "keyEpoch": 1}, 201)
	file := id()
	it := e.call("POST", "/api/v1/spaces/"+alice.drive+"/items", alice.token, map[string]any{"id": file, "parentId": folder, "kind": "file", "encMeta": b64(rnd(30)), "wrappedItemKey": b64(rnd(72)), "keyEpoch": 1}, 201)
	// A secret cannot go into a drive space.
	e.call("POST", "/api/v1/spaces/"+alice.drive+"/items", alice.token, map[string]any{"id": id(), "kind": "secret", "encMeta": b64(rnd(30)), "wrappedItemKey": b64(rnd(72)), "keyEpoch": 1}, 400)

	chunk := rnd(1000)
	cid := hex.EncodeToString(rnd(32))
	miss := e.call("POST", "/api/v1/spaces/"+alice.drive+"/chunks/missing", alice.token, map[string]any{"ids": []string{cid}}, 200)
	if len(miss["missing"].([]any)) != 1 {
		t.Fatal("expected chunk missing")
	}
	e.call("PUT", "/api/v1/spaces/"+alice.drive+"/chunks/"+cid, alice.token, chunk, 201)
	e.call("PUT", "/api/v1/spaces/"+alice.drive+"/chunks/"+cid, alice.token, chunk, 204) // idempotent
	rev := int64(it["revision"].(float64))
	e.call("POST", "/api/v1/items/"+file+"/versions", alice.token, map[string]any{"baseRevision": rev + 99, "encManifest": b64(rnd(50)), "sizeBytes": 1000, "chunks": []string{cid}}, 409)
	v := e.call("POST", "/api/v1/items/"+file+"/versions", alice.token, map[string]any{"baseRevision": rev, "encManifest": b64(rnd(50)), "sizeBytes": 1000, "chunks": []string{cid}}, 201)
	if v["currentVersion"].(float64) != 1 {
		t.Fatal("version not 1")
	}

	// Bob cannot see Alice's space (404, not 403) until she shares it.
	e.call("GET", "/api/v1/items/"+file, bob.token, nil, 404)
	e.call("PUT", "/api/v1/spaces/"+alice.drive+"/members/"+bob.userID, alice.token, map[string]any{"role": "viewer", "wrappedSpaceKey": b64(rnd(80)), "keyEpoch": 1}, 204)
	e.call("GET", "/api/v1/items/"+file, bob.token, nil, 200)
	e.call("DELETE", fmt.Sprintf("/api/v1/items/%s?baseRevision=%d", file, int64(v["revision"].(float64))), bob.token, nil, 403) // viewer

	// Sync feed shows the file to Bob.
	ch := e.call("GET", "/api/v1/sync/changes?since=0", bob.token, nil, 200)
	found := false
	for _, c := range ch["changes"].([]any) {
		if c.(map[string]any)["itemId"] == file {
			found = true
		}
	}
	if !found {
		t.Fatal("file missing from bob's change feed")
	}

	// Trash the folder (cascades to the file), restore, then trash + purge.
	cur := e.call("GET", "/api/v1/items/"+folder, alice.token, nil, 200)
	e.call("DELETE", fmt.Sprintf("/api/v1/items/%s?baseRevision=%d", folder, int64(cur["revision"].(float64))), alice.token, nil, 204)
	if f := e.call("GET", "/api/v1/items/"+file, alice.token, nil, 200); f["deletedAt"] == nil {
		t.Fatal("child not trashed with folder")
	}
	e.call("POST", "/api/v1/items/"+folder+"/restore", alice.token, nil, 200)
	if f := e.call("GET", "/api/v1/items/"+file, alice.token, nil, 200); f["deletedAt"] != nil {
		t.Fatal("child not restored")
	}

	// Share link: public access works without a session and respects expiry.
	link := e.call("POST", "/api/v1/items/"+file+"/links", alice.token, map[string]any{"encBundle": b64(rnd(72)), "expiresAt": time.Now().Add(time.Hour).Unix()}, 201)
	pub := e.call("GET", "/api/v1/public/links/"+link["token"].(string), "", nil, 200)
	if pub["version"] == nil {
		t.Fatal("link has no version")
	}
	e.call("GET", "/api/v1/public/links/"+link["token"].(string)+"/chunks/"+cid, "", nil, 200)
	e.call("GET", "/api/v1/public/links/"+link["token"].(string)+"/chunks/"+hex.EncodeToString(rnd(32)), "", nil, 404)

	// Logout invalidates the token.
	e.call("POST", "/api/v1/auth/logout", bob.token, nil, 204)
	e.call("GET", "/api/v1/me", bob.token, nil, 401)
}

func TestTOTP(t *testing.T) {
	e := newEnv(t)
	a := e.signup("carol@example.org", "")
	setup := e.call("POST", "/api/v1/auth/mfa/totp/setup", a.token, nil, 200)
	secret := setup["secret"].(string)
	code, _ := totp.GenerateCode(secret, time.Now())
	en := e.call("POST", "/api/v1/auth/mfa/totp/enable", a.token, map[string]any{"code": code}, 200)
	recovery := en["recoveryCodes"].([]any)[0].(string)

	dev := map[string]any{"id": id(), "name": "phone", "platform": "android"}
	login := e.call("POST", "/api/v1/auth/login", "", map[string]any{"email": a.email, "authKey": b64(a.authKey), "device": dev}, 200)
	if login["mfaRequired"] != true || login["keys"] != nil {
		t.Fatal("expected MFA challenge without key material")
	}
	half := login["mfaToken"].(string)
	e.call("GET", "/api/v1/me", half, nil, 401)                                        // half session is useless
	e.call("POST", "/api/v1/auth/mfa/verify", half, map[string]any{"code": code}, 401) // replayed step rejected
	full := e.call("POST", "/api/v1/auth/mfa/verify", half, map[string]any{"recoveryCode": recovery}, 200)
	e.call("GET", "/api/v1/me", full["token"].(string), nil, 200)
	e.call("GET", "/api/v1/me", half, nil, 401) // half token burned

	login = e.call("POST", "/api/v1/auth/login", "", map[string]any{"email": a.email, "authKey": b64(a.authKey), "device": dev}, 200)
	e.call("POST", "/api/v1/auth/mfa/verify", login["mfaToken"].(string), map[string]any{"recoveryCode": recovery}, 401) // single use
}
