-- Radar live sweep: the newest reading from the sweeping radar, one row per station.
--
-- Why this file exists
-- --------------------
-- Station 3 is now a servo sweeping 180 degrees with an ultrasonic sensor on it.
-- It has no Wi-Fi: the board prints one JSON line per reading over USB serial and
-- the laptop bridge posts it to the platform.
--
-- The event log is the wrong place for that stream. A sweep produces tens of
-- readings a second, and `security_events` is a durable, alerting log - filling it
-- with angles would drown the real detections and ring the phone for a servo.
--
-- So the stream gets one row per station, overwritten in place: the current angle,
-- the current distance and whether that reading is a detection. The page polls
-- that row twice a second and draws the sweep from it. Detections still go through
-- `station_event` exactly as before, so the presence state, the alert chain and
-- Telegram are unchanged.
--
-- The bridge writes with the station token, through radar_live_report below, the
-- same way it writes events. Nothing here is readable with the anon key.

begin;

create table if not exists public.radar_live (
  id                 uuid primary key default gen_random_uuid(),
  tenant_id          uuid not null default '7f3a1c62-9b4d-4e21-9a3f-1c2d3e4f5a6b'::uuid references public.tenants(id) on delete cascade,
  station_identifier text not null,
  angle              integer,
  distance_cm        integer,
  hit                boolean not null default false,
  range_cm           integer,
  firmware           text,
  updated_at         timestamptz not null default now(),
  unique (tenant_id, station_identifier)
);

alter table public.radar_live enable row level security;
revoke all on public.radar_live from anon;
grant select on public.radar_live to authenticated;
grant all on public.radar_live to service_role;

drop policy if exists radar_live_select on public.radar_live;
create policy radar_live_select on public.radar_live
  for select to authenticated
  using (tenant_id = public.current_tenant_id());

-- The bridge's write path. One call per reading it keeps (at most five a second),
-- authenticated by the same device token the other station calls use.
create or replace function public.radar_live_report(p_token text, p_payload jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $fn$
declare
  v_station text;
  v_row     public.radar_live;
  v_angle   integer;
  v_cm      integer;
begin
  v_station := public.station_check_token(p_token);
  if v_station is null then
    raise exception 'bad station token' using errcode = '28000';
  end if;
  if p_payload is null or jsonb_typeof(p_payload) <> 'object' then
    raise exception 'payload must be a JSON object' using errcode = '22023';
  end if;

  v_angle := nullif(p_payload ->> 'angle', '')::integer;
  v_cm    := nullif(p_payload ->> 'distance_cm', '')::integer;

  -- A servo only sweeps 0..180 and a sonar that answers nothing reports 999.
  if v_angle is not null and (v_angle < 0 or v_angle > 180) then
    raise exception 'angle must be between 0 and 180' using errcode = '22023';
  end if;
  if v_cm is not null and (v_cm < 0 or v_cm > 1000) then
    raise exception 'distance_cm must be between 0 and 1000' using errcode = '22023';
  end if;

  insert into public.radar_live (
    station_identifier, angle, distance_cm, hit, range_cm, firmware, updated_at
  ) values (
    coalesce(nullif(p_payload ->> 'station_identifier', ''), v_station),
    v_angle,
    v_cm,
    coalesce((p_payload ->> 'hit')::boolean, false),
    nullif(p_payload ->> 'range_cm', '')::integer,
    nullif(left(p_payload ->> 'firmware', 80), ''),
    now()
  )
  on conflict (tenant_id, station_identifier) do update set
    angle       = excluded.angle,
    distance_cm = excluded.distance_cm,
    hit         = excluded.hit,
    range_cm    = coalesce(excluded.range_cm, public.radar_live.range_cm),
    firmware    = coalesce(excluded.firmware, public.radar_live.firmware),
    updated_at  = now()
  returning * into v_row;

  update public.station_tokens set last_seen_at = now() where token = p_token;

  return jsonb_build_object('success', true, 'data', to_jsonb(v_row));
end $fn$;

revoke all on function public.radar_live_report(text, jsonb) from public;
grant execute on function public.radar_live_report(text, jsonb) to anon, authenticated;

commit;
