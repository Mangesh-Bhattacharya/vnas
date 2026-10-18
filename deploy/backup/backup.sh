#!/usr/bin/env bash
# Encrypted, deduplicated, versioned backups with restic (open source).
#
#   export RESTIC_REPOSITORY=/mnt/usb/vnas-backup        # or s3:..., b2:..., sftp:user@host:/path, rest:...
#   export RESTIC_PASSWORD_FILE=/root/.vnas-restic-pass  # keep a copy OFF this machine (printed / password manager)
#   restic init                                          # once
#   ./backup.sh                                          # daily via cron or a systemd timer
#
# What is backed up: database snapshot, encrypted blobs, server keys, config.
# User content is already end-to-end encrypted; restic encrypts everything again (AES-256 + Poly1305).
set -euo pipefail

DATA_DIR="${VNAS_DATA_DIR:-/var/lib/docker/volumes/vnas_vnas-data/_data}"
COMPOSE_DIR="${COMPOSE_DIR:-$(cd "$(dirname "$0")/.." && pwd)}"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

echo "1/4 consistent database snapshot"
if command -v docker >/dev/null && docker compose -f "$COMPOSE_DIR/docker-compose.yml" ps vnasd --status running -q | grep -q .; then
  docker compose -f "$COMPOSE_DIR/docker-compose.yml" exec -T vnasd vnasd backup-db /data/.snapshot.db
  mv "$DATA_DIR/.snapshot.db" "$STAGE/vnas.db"
else
  vnasd backup-db "$STAGE/vnas.db"
fi

echo "2/4 copy server keys and config"
cp "$DATA_DIR/server-keys.json" "$STAGE/"
cp "$COMPOSE_DIR/.env" "$COMPOSE_DIR/Caddyfile" "$STAGE/" 2>/dev/null || true

echo "3/4 snapshot: db first, then blobs (blobs are immutable and content-addressed)"
restic backup --tag vnas --host vnas "$STAGE" "$DATA_DIR/blobs"

echo "4/4 retention + integrity"
restic forget --tag vnas --keep-daily 7 --keep-weekly 5 --keep-monthly 12 --prune
restic check --read-data-subset=2%
echo "backup complete"
