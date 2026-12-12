#!/bin/sh
set -eu

# Assign PostgreSQL role passwords from container environment variables on first bootstrap
# without storing static credentials in SQL migration files.
: "${SECURESTACK_API_DB_PASSWORD:?SECURESTACK_API_DB_PASSWORD is required}"
: "${SECURESTACK_WORKER_DB_PASSWORD:?SECURESTACK_WORKER_DB_PASSWORD is required}"
: "${SECURESTACK_ADVISORY_SYNC_DB_PASSWORD:?SECURESTACK_ADVISORY_SYNC_DB_PASSWORD is required}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v api_pw="$SECURESTACK_API_DB_PASSWORD" \
  -v worker_pw="$SECURESTACK_WORKER_DB_PASSWORD" \
  -v sync_pw="$SECURESTACK_ADVISORY_SYNC_DB_PASSWORD" <<'EOSQL'
ALTER ROLE securestack_api WITH PASSWORD :'api_pw';
ALTER ROLE securestack_worker WITH PASSWORD :'worker_pw';
ALTER ROLE securestack_advisory_sync WITH PASSWORD :'sync_pw';
EOSQL
