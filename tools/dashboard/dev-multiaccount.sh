#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Start the local database (when Docker is here) and then the dashboard. README.md has the one-time
# setup. To load several accounts at once, see .env.accounts.example.
set -euo pipefail
cd "$(dirname "$0")"

# Start local Postgres if docker compose is available and the container isn't
# already running.
if command -v docker &>/dev/null && [ -f docker-compose.yml ]; then
  docker compose up -d
fi

exec pnpm dev "$@"
