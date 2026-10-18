#!/usr/bin/env bash
# Restore a vNAS server from a restic backup onto a fresh machine.
#   export RESTIC_REPOSITORY=... RESTIC_PASSWORD_FILE=...
#   ./restore.sh [snapshot-id|latest] /var/lib/vnas
set -euo pipefail
SNAP="${1:-latest}"
TARGET="${2:?target data dir, e.g. /var/lib/vnas or the docker volume path}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

restic restore "$SNAP" --tag vnas --target "$TMP"
STAGE="$(find "$TMP" -name vnas.db -printf '%h\n' | head -1)"
BLOBS="$(find "$TMP" -type d -name blobs | head -1)"

install -d -m 0700 "$TARGET"
cp "$STAGE/vnas.db" "$TARGET/vnas.db"
cp "$STAGE/server-keys.json" "$TARGET/server-keys.json"
chmod 0600 "$TARGET/vnas.db" "$TARGET/server-keys.json"
rsync -a "$BLOBS/" "$TARGET/blobs/"

echo "Restored to $TARGET. Next:"
echo "  1. start vnasd and run: vnasd audit-verify"
echo "  2. sign in from a client; clients re-sync automatically (their caches are not needed)"
echo "  3. if server-keys.json was lost, users must re-enrol TOTP; their data is unaffected"
