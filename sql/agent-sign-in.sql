-- @mattvolta/agent-sign-in: reference tables for supabaseAgentStore.
--
-- A reference, not a migration: copy it into your app's own migration, rename
-- the three tables (and their constraints and indexes) to your app's names,
-- and pass the same names to supabaseAgentStore(db, { clients, requests, connections }).
--
--   agent_oauth_clients    assistants that registered (self-given name, allowed
--                          return addresses). Service key only.
--   agent_oauth_requests   a sign-in in progress: the PKCE challenge, state and,
--                          once approved, the one-time code's hash. Lives for the
--                          kit's request lifetime. Service key only.
--   agent_connections      one approval by one person: SHA-256 hashes and expiry
--                          times of the current access and refresh tokens. The
--                          person reads the display columns of their own rows.
--
-- New public tables in a Supabase project give anon and authenticated every
-- right by default, so this first revokes everything, then grants back only
-- what is listed.
--
-- Rollback: drop table if exists public.agent_oauth_requests, public.agent_connections, public.agent_oauth_clients;

begin;

create table if not exists public.agent_oauth_clients (
  client_id text primary key check (char_length(client_id) between 8 and 100),
  client_name text not null check (char_length(btrim(client_name)) between 1 and 100),
  redirect_uris text[] not null check (cardinality(redirect_uris) between 1 and 10),
  created_at timestamptz not null default now()
);

create table if not exists public.agent_connections (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  client_id text not null references public.agent_oauth_clients (client_id) on delete restrict,
  client_name text not null check (char_length(btrim(client_name)) between 1 and 100),
  redirect_host text not null check (char_length(redirect_host) between 1 and 255),
  created_at timestamptz not null default now(),
  last_used_at timestamptz,
  revoked_at timestamptz,
  access_hash text unique check (access_hash is null or access_hash ~ '^[0-9a-f]{64}$'),
  access_expires_at timestamptz,
  refresh_hash text unique check (refresh_hash is null or refresh_hash ~ '^[0-9a-f]{64}$'),
  refresh_expires_at timestamptz,
  constraint agent_connections_revoked_is_empty check (revoked_at is null or (access_hash is null and refresh_hash is null))
);
create index if not exists agent_connections_user_idx on public.agent_connections (user_id);
create index if not exists agent_connections_client_idx on public.agent_connections (client_id);

create table if not exists public.agent_oauth_requests (
  id uuid primary key default gen_random_uuid(),
  client_id text not null references public.agent_oauth_clients (client_id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  redirect_uri text not null check (char_length(redirect_uri) <= 2000),
  state text check (state is null or char_length(state) <= 2000),
  code_challenge text not null check (code_challenge ~ '^[A-Za-z0-9_-]{43,128}$'),
  code_hash text unique check (code_hash is null or code_hash ~ '^[0-9a-f]{64}$'),
  connection_id uuid references public.agent_connections (id) on delete cascade,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);
create index if not exists agent_oauth_requests_user_idx on public.agent_oauth_requests (user_id);
create index if not exists agent_oauth_requests_client_idx on public.agent_oauth_requests (client_id);
create index if not exists agent_oauth_requests_connection_idx on public.agent_oauth_requests (connection_id);

alter table public.agent_oauth_clients enable row level security;
alter table public.agent_oauth_requests enable row level security;
alter table public.agent_connections enable row level security;

-- A person reads their own connections (display columns only, by the grant below).
drop policy if exists agent_connections_owner_read on public.agent_connections;
create policy agent_connections_owner_read on public.agent_connections
  for select to authenticated using (user_id = (select auth.uid()));

revoke all on table public.agent_oauth_clients, public.agent_oauth_requests, public.agent_connections
  from public, anon, authenticated, service_role;
grant select, insert on table public.agent_oauth_clients to service_role;
grant select, insert, update, delete on table public.agent_oauth_requests to service_role;
grant select, insert, update on table public.agent_connections to service_role;
grant select (id, client_name, redirect_host, created_at, last_used_at, revoked_at) on table public.agent_connections to authenticated;

commit;
