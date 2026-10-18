// Package storage abstracts where encrypted chunks live. Blobs are already
// ciphertext, so backends need durability, not confidentiality — but run them
// on an encrypted volume anyway (defense in depth for metadata like sizes).
package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

var ErrNotFound = errors.New("blob not found")

// BlobStore is implemented by local disk (below), and is the extension point
// for an S3-compatible backend (MinIO, Garage, Backblaze B2, AWS) or an
// SMB/NFS mount (which is just Local pointed at the mount path).
type BlobStore interface {
	Put(ctx context.Context, key string, r io.Reader, size int64) error
	Get(ctx context.Context, key string) (io.ReadCloser, int64, error)
	Exists(ctx context.Context, key string) (bool, error)
	Delete(ctx context.Context, key string) error
}

var keyRe = regexp.MustCompile(`^[0-9a-f]{32}/[0-9a-f]{64}$`)

// Key builds the storage key "<spaceID>/<chunkID>". Both parts are validated hex,
// so keys can never contain path separators or traversal sequences.
func Key(spaceID, chunkID string) (string, error) {
	k := spaceID + "/" + chunkID
	if !keyRe.MatchString(k) {
		return "", fmt.Errorf("invalid blob key")
	}
	return k, nil
}

type Local struct{ root string }

func NewLocal(root string) (*Local, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	return &Local{root: abs}, nil
}

func (l *Local) path(key string) (string, error) {
	if !keyRe.MatchString(key) {
		return "", fmt.Errorf("invalid blob key")
	}
	// fan out by the first two hex chars of the chunk id to keep directories small
	space, chunk := key[:32], key[33:]
	return filepath.Join(l.root, space, chunk[:2], chunk), nil
}

// Put writes atomically: temp file, fsync, rename. A crash never leaves a torn blob.
func (l *Local) Put(_ context.Context, key string, r io.Reader, size int64) error {
	p, err := l.path(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".up-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(tmp, io.LimitReader(r, size+1))
	if err == nil && n != size {
		err = fmt.Errorf("size mismatch: got %d want %d", n, size)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

func (l *Local) Get(_ context.Context, key string) (io.ReadCloser, int64, error) {
	p, err := l.path(key)
	if err != nil {
		return nil, 0, err
	}
	f, err := os.Open(p) // #nosec G304 -- p is built by path(), which only accepts hex keys matching keyRe
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, ErrNotFound
	}
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, st.Size(), nil
}

func (l *Local) Exists(_ context.Context, key string) (bool, error) {
	p, err := l.path(key)
	if err != nil {
		return false, err
	}
	_, err = os.Stat(p)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func (l *Local) Delete(_ context.Context, key string) error {
	p, err := l.path(key)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// FreeBytes is used by the capacity alert; see health package.
func (l *Local) Root() string { return l.root }
