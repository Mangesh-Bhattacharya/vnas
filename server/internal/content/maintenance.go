package content

import (
	"context"
	"database/sql"
	"log/slog"
	"time"

	"github.com/vnas/vnas/server/internal/db"
	"github.com/vnas/vnas/server/internal/storage"
)

// RunMaintenance runs hourly housekeeping until ctx is cancelled:
// trash expiry, version pruning, unreferenced-chunk GC, expired sessions.
func (s *Service) RunMaintenance(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if err := s.maintain(ctx); err != nil {
			slog.Error("maintenance", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Service) maintain(ctx context.Context) error {
	now := time.Now()
	s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at < ?`, now.Unix())

	// 1. Auto-purge trash older than retention.
	rows, err := s.db.QueryContext(ctx, `SELECT id, space_id FROM items WHERE deleted_at IS NOT NULL AND deleted_at < ? AND (parent_id IS NULL OR parent_id NOT IN (SELECT id FROM items WHERE deleted_at IS NOT NULL))`,
		now.Add(-s.cfg.TrashRetention).Unix())
	if err != nil {
		return err
	}
	type pair struct{ id, space string }
	var roots []pair
	for rows.Next() {
		var p pair
		rows.Scan(&p.id, &p.space)
		roots = append(roots, p)
	}
	rows.Close()
	for _, p := range roots {
		err := db.Tx(ctx, s.db, func(tx *sql.Tx) error {
			ids, err := subtree(tx, p.id)
			if err != nil {
				return err
			}
			return purgeItems(tx, p.space, ids)
		})
		if err != nil {
			return err
		}
	}

	// 2. Keep only the newest N versions of each file (the current one always survives).
	if _, err := s.db.ExecContext(ctx, `DELETE FROM item_versions WHERE (item_id, version_no) IN (
		SELECT v.item_id, v.version_no FROM item_versions v JOIN items i ON i.id = v.item_id
		WHERE v.version_no <= i.current_version - ?)`, s.cfg.VersionsToKeep); err != nil {
		return err
	}

	// 3. GC chunks no version references. The 24h grace period protects
	//    uploads that are in flight but not yet committed.
	crows, err := s.db.QueryContext(ctx, `SELECT c.space_id, c.id FROM chunks c
		WHERE c.created_at < ? AND NOT EXISTS (SELECT 1 FROM version_chunks vc WHERE vc.space_id = c.space_id AND vc.chunk_id = c.id) LIMIT 10000`,
		now.Add(-24*time.Hour).Unix())
	if err != nil {
		return err
	}
	var dead []pair
	for crows.Next() {
		var p pair
		crows.Scan(&p.space, &p.id)
		dead = append(dead, p)
	}
	crows.Close()
	for _, c := range dead {
		key, err := storage.Key(c.space, c.id)
		if err != nil {
			continue
		}
		if err := s.blobs.Delete(ctx, key); err != nil {
			slog.Warn("gc delete", "key", key, "err", err)
			continue
		}
		s.db.ExecContext(ctx, `DELETE FROM chunks WHERE space_id = ? AND id = ?`, c.space, c.id)
	}
	// 4. Deleted spaces (no members left) disappear once their chunks are collected.
	s.db.ExecContext(ctx, `DELETE FROM spaces WHERE id NOT IN (SELECT space_id FROM space_members) AND id NOT IN (SELECT space_id FROM chunks)`)
	if len(roots) > 0 || len(dead) > 0 {
		slog.Info("maintenance", "purged_roots", len(roots), "gc_chunks", len(dead))
	}
	return nil
}
