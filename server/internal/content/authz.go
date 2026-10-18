// Package content serves spaces, items (files, folders, notes, secrets,
// records), file versions, encrypted chunks, the sync feed and share links.
// Every handler resolves the caller's role on the target space first;
// unknown and forbidden spaces both answer 404 so ids cannot be probed.
package content

import (
	"context"
	"database/sql"
	"errors"

	"github.com/vnas/vnas/server/internal/auth"
	"github.com/vnas/vnas/server/internal/httpx"
)

type SpaceRole string

const (
	Owner  SpaceRole = "owner"
	Editor SpaceRole = "editor"
	Viewer SpaceRole = "viewer"
)

type access struct {
	SpaceID   string
	SpaceKind string
	Role      SpaceRole
	OwnerID   string
}

// spaceAccess returns the caller's access to a space, or 404.
func (s *Service) spaceAccess(ctx context.Context, p *auth.Principal, spaceID string) (*access, error) {
	if !httpx.ValidID(spaceID) {
		return nil, httpx.ErrNotFound
	}
	a := &access{SpaceID: spaceID}
	err := s.db.QueryRowContext(ctx, `SELECT sp.kind, sp.owner_id, m.role FROM spaces sp JOIN space_members m ON m.space_id = sp.id WHERE sp.id = ? AND m.user_id = ?`,
		spaceID, p.UserID).Scan(&a.SpaceKind, &a.OwnerID, &a.Role)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, httpx.ErrNotFound
	}
	return a, err
}

// itemAccess resolves an item and the caller's access to its space.
func (s *Service) itemAccess(ctx context.Context, p *auth.Principal, itemID string) (*access, error) {
	if !httpx.ValidID(itemID) {
		return nil, httpx.ErrNotFound
	}
	var spaceID string
	err := s.db.QueryRowContext(ctx, `SELECT space_id FROM items WHERE id = ?`, itemID).Scan(&spaceID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, httpx.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return s.spaceAccess(ctx, p, spaceID)
}

func (a *access) requireWrite(p *auth.Principal) error {
	if !p.CanWrite() || (a.Role != Owner && a.Role != Editor) {
		return httpx.ErrForbidden
	}
	return nil
}

func (a *access) requireOwner() error {
	if a.Role != Owner {
		return httpx.ErrForbidden
	}
	return nil
}

// allowedKinds keeps vaults holding secrets, notebooks holding notes, etc.
var allowedKinds = map[string]map[string]bool{
	"drive":   {"folder": true, "file": true},
	"vault":   {"folder": true, "secret": true},
	"notes":   {"folder": true, "note": true},
	"records": {"folder": true, "record": true},
}
