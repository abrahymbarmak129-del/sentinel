-- Hard Dashboard: the three physical stations, their roles, and the alert fan-out.
--
-- Why this file exists
-- --------------------
-- The console had a Physical Security page that listed every registered device and the newest
-- station events, but no view of the platform as the three stations it is actually built from
-- (the display board, the physical-security station and the vault), and no record of whether an
-- alert reached anybody. Two things were missing:
--   1. a role binding: which station identifier plays which part on the demo table;
--   2. a delivery trail: an event raises a site notification and a Telegram message, and the
--      console can say whether that message was actually accepted by Telegram.
--
-- What is deliberately NOT in this file: the Telegram bot token. It lives in Supabase Vault
-- under the secret name `telegram_bot_token`, so the token is one setting for the whole
-- platform (the Cyctex bot uses the same one) and no committed file ever carries it.
--
-- Honesty rule this schema serves: a station with no recent heartbeat is not connected, and a
-- Telegram message that was not configured is recorded as `skipped`, never as `sent`.

begin;

-- ---------------------------------------------------------------------------
-- 1. Which station plays which part.
-- ---------------------------------------------------------------------------
create table if not exists public.station_roles (
  id                 uuid primary key default gen_random_uuid(),
  tenant_id          uuid not null default '7f3a1c62-9b4d-4e21-9a3f-1c2d3e4f5a6b'::uuid references public.tenants(id) on delete cascade,
  role               text not null check (role in ('display', 'physical', 'vault')),
  station_identifier text not null,
  label              text,
  updated_by         uuid,
  updated_at         timestamptz not null default now(),
  unique (tenant_id, role),
  unique (tenant_id, station_identifier)
);

alter table public.station_roles enable row level security;
revoke all on public.station_roles from anon;
grant select, insert, update, delete on public.station_roles to authenticated;
grant all on public.station_roles to service_role;

drop policy if exists station_roles_select on public.station_roles;
create policy station_roles_select on public.station_roles
  for select to authenticated
  using (tenant_id = public.current_tenant_id());

drop policy if exists station_roles_write on public.station_roles;
create policy station_roles_write on public.station_roles
  for all to authenticated
  using (tenant_id = public.current_tenant_id() and public.is_admin_or_analyst())
  with check (tenant_id = public.current_tenant_id() and public.is_admin_or_analyst());

-- ---------------------------------------------------------------------------
-- 2. Alert channels. Non-secret settings only; the bot token stays in Vault.
-- ---------------------------------------------------------------------------
create table if not exists public.alert_channels (
  id          uuid primary key default gen_random_uuid(),
  tenant_id   uuid not null default '7f3a1c62-9b4d-4e21-9a3f-1c2d3e4f5a6b'::uuid references public.tenants(id) on delete cascade,
  channel     text not null check (channel in ('telegram')),
  chat_id     text,
  is_enabled  boolean not null default true,
  secret_name text not null default 'telegram_bot_token',
  updated_at  timestamptz not null default now(),
  unique (tenant_id, channel)
);

alter table public.alert_channels enable row level security;
revoke all on public.alert_channels from anon;
grant select, insert, update on public.alert_channels to authenticated;
grant all on public.alert_channels to service_role;

drop policy if exists alert_channels_select on public.alert_channels;
create policy alert_channels_select on public.alert_channels
  for select to authenticated
  using (tenant_id = public.current_tenant_id());

drop policy if exists alert_channels_write on public.alert_channels;
create policy alert_channels_write on public.alert_channels
  for all to authenticated
  using (tenant_id = public.current_tenant_id() and public.is_admin_or_analyst())
  with check (tenant_id = public.current_tenant_id() and public.is_admin_or_analyst());

insert into public.alert_channels (channel, is_enabled)
values ('telegram', true)
on conflict (tenant_id, channel) do nothing;

-- ---------------------------------------------------------------------------
-- 3. What happened to each alert we tried to send.
-- ---------------------------------------------------------------------------
create table if not exists public.alert_deliveries (
  id         uuid primary key default gen_random_uuid(),
  tenant_id  uuid not null default '7f3a1c62-9b4d-4e21-9a3f-1c2d3e4f5a6b'::uuid references public.tenants(id) on delete cascade,
  event_id   uuid references public.security_events(id) on delete cascade,
  channel    text not null,
  status     text not null check (status in ('queued', 'sent', 'failed', 'skipped')),
  detail     text,
  request_id bigint,
  created_at timestamptz not null default now()
);

create index if not exists alert_deliveries_event_idx on public.alert_deliveries (event_id, created_at desc);

alter table public.alert_deliveries enable row level security;
revoke all on public.alert_deliveries from anon;
grant select on public.alert_deliveries to authenticated;
grant all on public.alert_deliveries to service_role;

drop policy if exists alert_deliveries_select on public.alert_deliveries;
create policy alert_deliveries_select on public.alert_deliveries
  for select to authenticated
  using (tenant_id = public.current_tenant_id());

-- ---------------------------------------------------------------------------
-- 4. The fan-out: a station event becomes a site notification and a Telegram
--    message, sent from the database itself so it fires whether or not anybody
--    has the console open.
-- ---------------------------------------------------------------------------
create or replace function public.station_alert_fanout()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $fn$
declare
  v_station  text;
  v_kind     text;
  v_text     text;
  v_level    public.notification_level;
  v_enabled  boolean;
  v_chat     text;
  v_secret   text;
  v_req      bigint;
begin
  -- Only physical station events. WAF traffic has its own alert path.
  if new.source is null or new.source not like 'station%' then
    return new;
  end if;

  v_station := coalesce(nullif(new.raw_payload->>'station', ''), new.source);
  v_kind    := nullif(new.raw_payload->>'event', '');
  v_level   := case new.severity
                 when 'critical' then 'critical'::public.notification_level
                 when 'high'     then 'warning'::public.notification_level
                 else 'info'::public.notification_level
               end;

  -- (a) the alert on the site
  insert into public.notifications (level, title, message, related_event_id, tenant_id)
  values (
    v_level,
    'Station alert · ' || v_station,
    coalesce(nullif(new.description, ''), initcap(replace(coalesce(v_kind, new.attack_category::text), '_', ' '))),
    new.id,
    new.tenant_id
  );

  -- (b) the alert on Telegram
  select is_enabled, chat_id into v_enabled, v_chat
    from public.alert_channels
   where tenant_id = new.tenant_id and channel = 'telegram';

  if not coalesce(v_enabled, false) then
    insert into public.alert_deliveries (tenant_id, event_id, channel, status, detail)
    values (new.tenant_id, new.id, 'telegram', 'skipped', 'Telegram alerts are switched off in the console');
    return new;
  end if;

  if v_chat is null or length(trim(v_chat)) = 0 then
    insert into public.alert_deliveries (tenant_id, event_id, channel, status, detail)
    values (new.tenant_id, new.id, 'telegram', 'skipped', 'No Telegram chat id set');
    return new;
  end if;

  select decrypted_secret into v_secret
    from vault.decrypted_secrets
   where name = 'telegram_bot_token';

  if v_secret is null or length(v_secret) < 10 then
    insert into public.alert_deliveries (tenant_id, event_id, channel, status, detail)
    values (new.tenant_id, new.id, 'telegram', 'skipped', 'No bot token saved as telegram_bot_token');
    return new;
  end if;

  v_text := '🚨 SENTINEL · ' || upper(new.severity::text) || E'\n'
            || 'Station: ' || v_station
            || case when v_kind is not null then E'\nEvent: ' || replace(v_kind, '_', ' ') else '' end
            || E'\n' || coalesce(new.description, new.attack_category::text)
            || E'\n' || to_char(new.detected_at at time zone 'Africa/Cairo', 'YYYY-MM-DD HH24:MI:SS') || ' (Cairo)';

  select net.http_post(
           url     := 'https://api.telegram.org/bot' || v_secret || '/sendMessage',
           headers := jsonb_build_object('Content-Type', 'application/json'),
           body    := jsonb_build_object('chat_id', v_chat, 'text', v_text, 'disable_web_page_preview', true),
           timeout_milliseconds := 5000
         )
    into v_req;

  insert into public.alert_deliveries (tenant_id, event_id, channel, status, detail, request_id)
  values (new.tenant_id, new.id, 'telegram', 'queued', 'Handed to Telegram', v_req);

  return new;
end $fn$;

drop trigger if exists trg_station_alert_fanout on public.security_events;
create trigger trg_station_alert_fanout
  after insert on public.security_events
  for each row execute function public.station_alert_fanout();

-- ---------------------------------------------------------------------------
-- 5. What the console reads: each delivery with the answer Telegram gave.
-- ---------------------------------------------------------------------------
create or replace view public.alert_delivery_status as
select d.id,
       d.event_id,
       d.channel,
       d.status,
       d.detail,
       d.request_id,
       d.created_at,
       r.status_code,
       r.timed_out,
       r.error_msg,
       case
         when d.status <> 'queued' then d.status
         when r.id is null then 'queued'
         when r.status_code = 200 then 'sent'
         when r.timed_out then 'failed'
         when r.status_code is null then 'failed'
         else 'failed'
       end as effective_status,
       -- What to show a human: the queue note while it is in flight, then the
       -- answer Telegram actually gave, so a refusal is never shown as "handed over".
       case
         when d.status <> 'queued' then d.detail
         when r.id is null then 'Waiting for Telegram to answer'
         when r.status_code = 200 then 'Telegram accepted the message'
         when r.timed_out then 'Telegram did not answer in time'
         when r.status_code is null then 'No answer from Telegram'
         else 'Telegram answered ' || r.status_code::text
              || case when left(btrim(r.content::text), 1) = '{'
                      then coalesce(': ' || left(r.content::jsonb->>'description', 120), '')
                      else '' end
       end as answer_detail
  from public.alert_deliveries d
  left join net._http_response r on r.id = d.request_id
 where d.tenant_id = public.current_tenant_id();

grant select on public.alert_delivery_status to authenticated;

-- ---------------------------------------------------------------------------
-- 6. One call the console makes to show the Telegram row honestly: is a token
--    saved, is a chat set, and what did the last attempt answer. The token
--    itself is never returned.
-- ---------------------------------------------------------------------------
create or replace function public.telegram_alert_status()
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $fn$
declare
  v_chat    text;
  v_enabled boolean;
  v_token   boolean;
  v_last    jsonb;
begin
  if public.current_tenant_id() is null then
    raise exception 'no tenant for this account' using errcode = '28000';
  end if;

  select is_enabled, chat_id into v_enabled, v_chat
    from public.alert_channels
   where tenant_id = public.current_tenant_id() and channel = 'telegram';

  select exists (select 1 from vault.decrypted_secrets where name = 'telegram_bot_token' and length(decrypted_secret) > 10)
    into v_token;

  select jsonb_build_object('status', s.effective_status, 'status_code', s.status_code,
                            'detail', s.answer_detail, 'at', s.created_at)
    into v_last
    from public.alert_delivery_status s
   where s.channel = 'telegram'
   order by s.created_at desc
   limit 1;

  return jsonb_build_object(
    'token_saved', v_token,
    'chat_id_set', v_chat is not null and length(trim(v_chat)) > 0,
    'chat_id', v_chat,
    'enabled', coalesce(v_enabled, false),
    'last_delivery', v_last
  );
end $fn$;

grant execute on function public.telegram_alert_status() to authenticated;

-- ---------------------------------------------------------------------------
-- 7. Keep the pg_net answer log small; the console only reads the newest days.
-- ---------------------------------------------------------------------------
do $$
begin
  if exists (select 1 from pg_extension where extname = 'pg_cron') then
    perform cron.unschedule('sentinel-alert-log-trim')
      where exists (select 1 from cron.job where jobname = 'sentinel-alert-log-trim');
    perform cron.schedule('sentinel-alert-log-trim', '20 3 * * *',
      $cron$delete from net._http_response where created < now() - interval '7 days'$cron$);
  end if;
end $$;

commit;
