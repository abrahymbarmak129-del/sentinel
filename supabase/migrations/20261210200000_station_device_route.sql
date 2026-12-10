-- Device route for the physical stations (replaces the service_role key).
-- The token rows are NOT in this file: they are inserted by the operator, so a
-- committed migration never carries a credential.

create table if not exists public.station_tokens (
  token        text primary key,
  station      text not null,
  active       boolean not null default true,
  created_at   timestamptz not null default now(),
  last_seen_at timestamptz
);

alter table public.station_tokens enable row level security;
revoke all on public.station_tokens from public, anon, authenticated;
grant select, insert, update, delete on public.station_tokens to service_role;

-- returns the station name for a good token, null otherwise
create or replace function public.station_check_token(p_token text)
returns text
language plpgsql
security definer
set search_path = public, pg_temp
as $fn$
declare v_station text;
begin
  if p_token is null or length(p_token) < 16 then return null; end if;
  select station into v_station from public.station_tokens where token = p_token and active;
  return v_station;
end $fn$;

create or replace function public.station_event(p_token text, p_payload jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $fn$
declare v_station text; v_row public.security_events;
begin
  v_station := public.station_check_token(p_token);
  if v_station is null then raise exception 'bad station token' using errcode = '28000'; end if;
  if p_payload is null or jsonb_typeof(p_payload) <> 'object' then
    raise exception 'payload must be a JSON object' using errcode = '22023';
  end if;

  insert into public.security_events (source, attack_category, severity, status, description, target_resource, source_ip, raw_payload)
  values (
    coalesce(nullif(left(p_payload->>'source', 80), ''), v_station),
    coalesce((p_payload->>'attack_category')::public.attack_category, 'other'),
    coalesce((p_payload->>'severity')::public.event_severity, 'medium'),
    coalesce((p_payload->>'status')::public.event_status, 'open'),
    nullif(left(p_payload->>'description', 600), ''),
    nullif(left(p_payload->>'target_resource', 200), ''),
    nullif(left(p_payload->>'source_ip', 60), ''),
    case when p_payload ? 'raw_payload' then p_payload->'raw_payload' else null end
  )
  returning * into v_row;

  update public.station_tokens set last_seen_at = now() where token = p_token;
  return jsonb_build_object('success', true, 'data', to_jsonb(v_row));
end $fn$;

create or replace function public.station_classification(p_token text, p_payload jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $fn$
declare v_station text; v_row public.attack_classifications; v_conf numeric;
begin
  v_station := public.station_check_token(p_token);
  if v_station is null then raise exception 'bad station token' using errcode = '28000'; end if;
  if p_payload is null or jsonb_typeof(p_payload) <> 'object' then
    raise exception 'payload must be a JSON object' using errcode = '22023';
  end if;
  if (p_payload->>'event_id') is null then
    raise exception 'event_id is required' using errcode = '22023';
  end if;
  v_conf := coalesce((p_payload->>'confidence_score')::numeric, 0.5);
  if v_conf < 0 or v_conf > 1 then
    raise exception 'confidence_score must be between 0 and 1' using errcode = '22023';
  end if;

  insert into public.attack_classifications (event_id, predicted_category, confidence_score, model_name, model_version, features)
  values (
    (p_payload->>'event_id')::uuid,
    coalesce((p_payload->>'predicted_category')::public.attack_category, 'other'),
    v_conf,
    coalesce(nullif(left(p_payload->>'model_name', 120), ''), 'station'),
    coalesce(nullif(left(p_payload->>'model_version', 60), ''), '1.0'),
    case when p_payload ? 'features' then p_payload->'features' else null end
  )
  returning * into v_row;

  update public.station_tokens set last_seen_at = now() where token = p_token;
  return jsonb_build_object('success', true, 'data', to_jsonb(v_row));
end $fn$;

create or replace function public.station_heartbeat(p_token text, p_payload jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $fn$
declare v_station text; v_res jsonb;
begin
  v_station := public.station_check_token(p_token);
  if v_station is null then raise exception 'bad station token' using errcode = '28000'; end if;
  if p_payload is null or jsonb_typeof(p_payload) <> 'object' then
    raise exception 'payload must be a JSON object' using errcode = '22023';
  end if;

  v_res := public.ingest_device_heartbeat(p_payload);
  update public.station_tokens set last_seen_at = now() where token = p_token;
  return v_res;
end $fn$;

create or replace function public.station_mode(p_token text, p_payload jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $fn$
declare v_station text; v_mode text; v_row public.system_logs;
begin
  v_station := public.station_check_token(p_token);
  if v_station is null then raise exception 'bad station token' using errcode = '28000'; end if;
  if p_payload is null or jsonb_typeof(p_payload) <> 'object' then
    raise exception 'payload must be a JSON object' using errcode = '22023';
  end if;
  v_mode := p_payload->>'mode';
  if v_mode is null or v_mode not in ('normal', 'hunting', 'maintenance') then
    raise exception 'mode must be normal, hunting or maintenance' using errcode = '22023';
  end if;

  insert into public.system_logs (level, component, action, message, details)
  values (
    (case when v_mode = 'normal' then 'info' else 'warning' end)::public.log_level,
    'platform_mode',
    v_mode,
    coalesce(nullif(left(p_payload->>'reason', 300), ''), 'Platform mode set to ' || v_mode),
    jsonb_build_object(
      'mode', v_mode,
      'prev_mode', p_payload->>'prev_mode',
      'station', coalesce(nullif(p_payload->>'station', ''), v_station),
      'reason', p_payload->>'reason'
    )
  )
  returning * into v_row;

  update public.station_tokens set last_seen_at = now() where token = p_token;
  return jsonb_build_object('success', true, 'data', to_jsonb(v_row));
end $fn$;

create or replace function public.station_events(p_token text, p_limit integer default 40)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $fn$
declare v_station text; v_out jsonb;
begin
  v_station := public.station_check_token(p_token);
  if v_station is null then raise exception 'bad station token' using errcode = '28000'; end if;

  select coalesce(jsonb_agg(jsonb_build_object('detected_at', e.detected_at)), '[]'::jsonb)
  into v_out
  from (
    select detected_at from public.security_events
    order by detected_at desc
    limit greatest(1, least(coalesce(p_limit, 40), 60))
  ) e;

  return v_out;
end $fn$;

create or replace function public.station_latest(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $fn$
declare v_station text; v_out jsonb;
begin
  v_station := public.station_check_token(p_token);
  if v_station is null then raise exception 'bad station token' using errcode = '28000'; end if;

  select jsonb_build_object(
    'id', e.id,
    'attack_category', e.attack_category,
    'severity', e.severity,
    'status', e.status,
    'detected_at', e.detected_at,
    'attack_classifications', coalesce((
      select jsonb_agg(jsonb_build_object('predicted_category', c.predicted_category, 'confidence_score', c.confidence_score))
      from public.attack_classifications c where c.event_id = e.id), '[]'::jsonb),
    'automated_responses', coalesce((
      select jsonb_agg(jsonb_build_object('response_type', r.response_type, 'status', r.status))
      from public.automated_responses r where r.event_id = e.id), '[]'::jsonb)
  )
  into v_out
  from public.security_events e
  where e.severity in ('high', 'critical')
  order by e.detected_at desc
  limit 1;

  return coalesce(v_out, 'null'::jsonb);
end $fn$;

revoke all on function public.station_check_token(text) from public, anon, authenticated;
revoke all on function public.station_event(text, jsonb) from public;
revoke all on function public.station_classification(text, jsonb) from public;
revoke all on function public.station_heartbeat(text, jsonb) from public;
revoke all on function public.station_mode(text, jsonb) from public;
revoke all on function public.station_events(text, integer) from public;
revoke all on function public.station_latest(text) from public;

grant execute on function public.station_event(text, jsonb) to anon, authenticated;
grant execute on function public.station_classification(text, jsonb) to anon, authenticated;
grant execute on function public.station_heartbeat(text, jsonb) to anon, authenticated;
grant execute on function public.station_mode(text, jsonb) to anon, authenticated;
grant execute on function public.station_events(text, integer) to anon, authenticated;
grant execute on function public.station_latest(text) to anon, authenticated;
