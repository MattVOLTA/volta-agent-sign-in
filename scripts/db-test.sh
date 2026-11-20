#!/usr/bin/env bash
# Runs the Supabase storage adapter against a real database: Supabase's
# Postgres image with the reference SQL applied, behind PostgREST, reached
# with @supabase/supabase-js as the service role, a signed-in person and anon.
# Needs Docker. Everything it starts is removed at the end.
set -euo pipefail
cd "$(dirname "$0")/.."

PG_IMAGE="${PG_IMAGE:-public.ecr.aws/supabase/postgres:17.6.1.166}"
REST_IMAGE="${REST_IMAGE:-public.ecr.aws/supabase/postgrest:v14.15}"
NAME="agent-sign-in-test-$$"
PORT="${PORT:-54399}"
JWT_SECRET="$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")"
DB_PASSWORD="$(node -e "console.log(require('crypto').randomBytes(16).toString('hex'))")"

cleanup() {
  docker rm -f "$NAME-rest" "$NAME-db" >/dev/null 2>&1 || true
  docker network rm "$NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker network create "$NAME" >/dev/null
docker run -d --name "$NAME-db" --network "$NAME" -e POSTGRES_PASSWORD="$DB_PASSWORD" "$PG_IMAGE" >/dev/null
for _ in $(seq 1 90); do
  if docker exec "$NAME-db" psql -U postgres -h localhost -tAc "select 1 from pg_roles where rolname = 'authenticator'" 2>/dev/null | grep -q 1 \
    && docker exec "$NAME-db" psql -U postgres -h localhost -tAc "select to_regclass('auth.users') is not null" 2>/dev/null | grep -q t; then break; fi
  sleep 1
done
sleep 2
docker exec -i "$NAME-db" psql -v ON_ERROR_STOP=1 -q -U supabase_admin -h localhost -d postgres \
  -c "alter role authenticator with login password '$DB_PASSWORD';" \
  -c "create or replace function auth.uid() returns uuid language sql stable as \$\$ select coalesce(nullif(current_setting('request.jwt.claim.sub', true), ''), (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub'))::uuid \$\$;" >/dev/null
# (The image's auth.uid() reads only the older per-claim setting; hosted
# Supabase's auth service replaces it with the definition above, which also
# reads the claims PostgREST sets.)
docker exec -i "$NAME-db" psql -v ON_ERROR_STOP=1 -q -U postgres -h localhost -d postgres < sql/agent-sign-in.sql
echo "reference SQL applied"

docker run -d --name "$NAME-rest" --network "$NAME" -p "127.0.0.1:$PORT:3000" \
  -e PGRST_DB_URI="postgres://authenticator:$DB_PASSWORD@$NAME-db:5432/postgres" \
  -e PGRST_DB_SCHEMAS=public -e PGRST_DB_ANON_ROLE=anon -e PGRST_JWT_SECRET="$JWT_SECRET" "$REST_IMAGE" >/dev/null
for _ in $(seq 1 60); do
  curl -sf "http://127.0.0.1:$PORT/" >/dev/null 2>&1 && break
  sleep 1
done

AGENT_DB_URL="http://127.0.0.1:$PORT" AGENT_DB_JWT_SECRET="$JWT_SECRET" AGENT_DB_CONTAINER="$NAME-db" \
  npx vitest run --config vitest.db.config.ts
