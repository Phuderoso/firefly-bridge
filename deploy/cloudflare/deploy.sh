#!/bin/sh
# Deploy the mailbox Worker, recording the version that was live before, for rollback.
set -eu
cd "$(dirname "$0")"
WR="./node_modules/.bin/wrangler"
[ -x "$WR" ] || WR="npx wrangler"
echo "Live before this deploy (keep this id for: wrangler rollback <id>):"
$WR deployments list 2>/dev/null | grep -m1 -E '^[[:space:]]*Version\(s\)|[0-9a-f]{8}-[0-9a-f]{4}' || echo "  (no previous deployment found)"
$WR deploy --message "firefly-bridge mailbox $(date -u +%Y-%m-%dT%H:%MZ)"
echo "Rollback: $WR rollback <previous version id> --message rollback"
