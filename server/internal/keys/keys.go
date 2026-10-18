// Package keys manages the server's own secrets. None of these can decrypt
// user data — that is end-to-end encrypted on clients. They protect:
//   - HMAC key: deterministic fake KDF salts so /prelogin does not reveal which emails exist
//   - Seal key: AES-256-GCM for TOTP secrets at rest
//   - Audit key: Ed25519 seed that signs every audit log row
package keys

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type Server struct {
	HMACKey  []byte             `json:"hmac"`
	SealKey  []byte             `json:"seal"`
	AuditKey ed25519.PrivateKey `json:"audit"`
}

// LoadOrCreate reads <dir>/server-keys.json, generating it (mode 0600) on first run.
// To use an external secret store, mount the file from it and point VNAS_DATA_DIR there.
func LoadOrCreate(dir string) (*Server, error) {
	path := filepath.Join(dir, "server-keys.json")
	b, err := os.ReadFile(path) // #nosec G304 -- dir is the operator-configured data directory, not user input
	if errors.Is(err, os.ErrNotExist) {
		k := &Server{HMACKey: Random(32), SealKey: Random(32)}
		_, k.AuditKey, _ = ed25519.GenerateKey(rand.Reader)
		out, _ := json.Marshal(k)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, out, 0o600); err != nil {
			return nil, err
		}
		return k, nil
	}
	if err != nil {
		return nil, err
	}
	var k Server
	if err := json.Unmarshal(b, &k); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if len(k.HMACKey) != 32 || len(k.SealKey) != 32 || len(k.AuditKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%s is malformed", path)
	}
	return &k, nil
}

func Random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // the OS CSPRNG failing is not recoverable
	}
	return b
}

func (k *Server) MAC(label string, msg []byte) []byte {
	m := hmac.New(sha256.New, k.HMACKey)
	m.Write([]byte(label))
	m.Write([]byte{0})
	m.Write(msg)
	return m.Sum(nil)
}

func (k *Server) Seal(plain []byte, aad string) []byte {
	block, _ := aes.NewCipher(k.SealKey)
	gcm, _ := cipher.NewGCM(block)
	nonce := Random(gcm.NonceSize())
	return gcm.Seal(nonce, nonce, plain, []byte(aad))
}

func (k *Server) Open(ct []byte, aad string) ([]byte, error) {
	block, _ := aes.NewCipher(k.SealKey)
	gcm, _ := cipher.NewGCM(block)
	if len(ct) < gcm.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	return gcm.Open(nil, ct[:gcm.NonceSize()], ct[gcm.NonceSize():], []byte(aad))
}
