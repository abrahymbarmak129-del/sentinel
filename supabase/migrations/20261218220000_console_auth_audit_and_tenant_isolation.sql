-- Console hardening: close the public read path, make the WAF log append-only, and give every
-- operational table a tenant so the data model can hold more than one customer.
--
-- Why this file exists
-- --------------------
-- The deployed console ran in "open access" demo mode: the page skipped sign-in, and the
-- database backed that up with `demo_read_anon` policies (SELECT true for the anon role) plus
-- the default grants that give anon SELECT on every public table. The result was that the
-- publishable key shipped inside the page could read waf_events and security_events straight
-- from the REST API, with no account at all. A sign-in screen on top of that is decoration.
--
-- This migration closes the database side:
--   1. drops every anonymous policy and revokes the anon role's table privileges;
--   2. introduces tenants, backfills all existing rows into one, and scopes reads and writes
--      to the caller's tenant through row level security;
--   3. makes waf_events append-only (no UPDATE, no DELETE through the API) so the audit trail
--      cannot be edited after the fact by the console or by a stolen user token;
--   4. makes the single-admin rule and the profile of the operator explicit on the tenant.
--
-- Rollback: this file is additive except for the dropped demo policies. To undo, re-create
-- `demo_read_anon`/`demo_insert_anon` and re-grant anon — that is exactly what must not happen
-- in a deployed system, so there is no rollback path on purpose.

begin;

-- ---------------------------------------------------------------------------
-- 1. The anonymous demo path is closed.
-- ---------------------------------------------------------------------------
do $$
declare t text;
begin
  for t in
    select tablename from pg_tables where schemaname = 'public'
  loop
    execute format('drop policy if exists demo_read_anon on public.%I', t);
    execute format('drop policy if exists demo_insert_anon on public.%I', t);
    execute format('drop policy if exists demo_write_anon on public.%I', t);
  end loop;
end $$;

revoke all privileges on all tables in schema public from anon;
revoke all privileges on all sequences in schema public from anon;
revoke all privileges on all functions in schema public from anon;
alter default privileges in schema public revoke all on tables from anon;
alter default privileges in schema public revoke all on sequences from anon;

-- ---------------------------------------------------------------------------
-- 2. Tenants.
-- ---------------------------------------------------------------------------
create table if not exists public.tenants (
  id uuid primary key default gen_random_uuid(),
  slug text not null unique,
  name text not null,
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);

alter table public.tenants enable row level security;
revoke all on public.tenants from anon;
grant select on public.tenants to authenticated;

insert into public.tenants (id, slug, name)
values ('7f3a1c62-9b4d-4e21-9a3f-1c2d3e4f5a6b', 'thertix', 'Thertix (Sentinel)')
on conflict (slug) do nothing;

-- The operator profile belongs to the default tenant. No default is set on the column: an
-- account that nobody put in a tenant must resolve to null and therefore see nothing.
alter table public.profiles add column if not exists tenant_id uuid references public.tenants(id);

update public.profiles
   set tenant_id = '7f3a1c62-9b4d-4e21-9a3f-1c2d3e4f5a6b'
 where tenant_id is null;

update public.profiles
   set role = 'admin'
 where email = 'abrahymbarmak129@gmail.com';

-- ---------------------------------------------------------------------------
-- 3. Every operational table gets a tenant column, backfilled to the default tenant.
-- ---------------------------------------------------------------------------
do $$
declare
  t text;
  tid uuid := '7f3a1c62-9b4d-4e21-9a3f-1c2d3e4f5a6b';
  tables text[] := array[
    'ai_agent_analyses','attack_classifications','auth_sessions','automated_responses',
    'blocked_ips','blocked_sessions','device_events','device_sensors','devices',
    'hardware_alerts','hardware_devices','monitored_assets','notifications',
    'security_events','security_incidents','sensor_readings','system_logs',
    'waf_events','waf_rules'
  ];
begin
  foreach t in array tables loop
    execute format('alter table public.%I add column if not exists tenant_id uuid', t);
    execute format('update public.%I set tenant_id = %L where tenant_id is null', t, tid);
    execute format('alter table public.%I alter column tenant_id set default %L', t, tid);
    execute format('alter table public.%I alter column tenant_id set not null', t);
    if not exists (
      select 1 from pg_constraint
       where conrelid = format('public.%I', t)::regclass and contype = 'f'
    ) then
      execute format('alter table public.%I add constraint %I foreign key (tenant_id) references public.tenants(id)',
                     t, t || '_tenant_fk');
    end if;
    execute format('create index if not exists %I on public.%I (tenant_id)', t || '_tenant_idx', t);
  end loop;
end $$;

-- ---------------------------------------------------------------------------
-- 4. Tenant-scoped row level security.
-- ---------------------------------------------------------------------------
create or replace function public.current_tenant_id()
returns uuid
language sql
stable
security definer
set search_path = public
as $$
  select tenant_id from public.profiles where id = auth.uid()
$$;

revoke all on function public.current_tenant_id() from public;
grant execute on function public.current_tenant_id() to authenticated;

do $$
declare
  t text;
  pol record;
  tables text[] := array[
    'ai_agent_analyses','attack_classifications','auth_sessions','automated_responses',
    'blocked_ips','blocked_sessions','device_events','device_sensors','devices',
    'hardware_alerts','hardware_devices','monitored_assets','notifications',
    'security_events','security_incidents','sensor_readings','system_logs','waf_rules'
  ];
begin
  foreach t in array tables loop
    -- Replace the flat "any authenticated user may read everything" policies with
    -- tenant-scoped ones. Writes keep the admin/analyst requirement and gain the tenant check.
    for pol in
      select policyname from pg_policies
       where schemaname = 'public' and tablename = t and 'authenticated' = any(roles)
    loop
      execute format('drop policy if exists %I on public.%I', pol.policyname, t);
    end loop;

    execute format(
      'create policy %I on public.%I for select to authenticated using (tenant_id = public.current_tenant_id())',
      t || '_tenant_read', t);
    execute format(
      'create policy %I on public.%I for insert to authenticated with check (tenant_id = public.current_tenant_id() and public.is_admin_or_analyst())',
      t || '_tenant_insert', t);
    execute format(
      'create policy %I on public.%I for update to authenticated using (tenant_id = public.current_tenant_id() and public.is_admin_or_analyst()) with check (tenant_id = public.current_tenant_id() and public.is_admin_or_analyst())',
      t || '_tenant_update', t);
    execute format(
      'create policy %I on public.%I for delete to authenticated using (tenant_id = public.current_tenant_id() and public.is_admin_or_analyst())',
      t || '_tenant_delete', t);
  end loop;
end $$;

-- profiles keeps its own-row rule, with the staff branch narrowed to the same tenant.
drop policy if exists profiles_select_own_or_staff on public.profiles;
create policy profiles_select_own_or_staff on public.profiles
  for select to authenticated
  using (
    auth.uid() = id
    or (public.is_admin_or_analyst() and tenant_id = public.current_tenant_id())
  );

-- tenants itself: a member may read the tenant they belong to.
drop policy if exists tenants_read_own on public.tenants;
create policy tenants_read_own on public.tenants
  for select to authenticated
  using (id = public.current_tenant_id());

-- ---------------------------------------------------------------------------
-- 5. waf_events is an audit log: append-only through the API.
-- ---------------------------------------------------------------------------
revoke insert, update, delete, truncate on public.waf_events from authenticated;
grant select on public.waf_events to authenticated;

create or replace function public.deny_audit_mutation()
returns trigger
language plpgsql
as $$
begin
  -- Direct database administration (the postgres role, i.e. psql/backups/retention jobs) may
  -- still operate. Every API role - anon, authenticated, service_role - is refused, so a
  -- stolen console token cannot rewrite history.
  if current_user in ('postgres', 'supabase_admin') then
    return case when tg_op = 'DELETE' then old else new end;
  end if;
  raise exception 'waf_events is an append-only audit log: % is not allowed', tg_op;
end $$;

drop trigger if exists waf_events_append_only on public.waf_events;
create trigger waf_events_append_only
  before update or delete on public.waf_events
  for each row execute function public.deny_audit_mutation();

-- ---------------------------------------------------------------------------
-- 6. Keep the ingest service working: service_role bypasses RLS and keeps its grants.
-- ---------------------------------------------------------------------------
grant select, insert on public.waf_events to service_role;
grant select, insert, update on public.security_events to service_role;

commit;
