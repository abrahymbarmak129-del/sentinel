-- The station token, for the page that reads the board over the USB cable.
--
-- Why this file exists
-- --------------------
-- The sweep used to reach the platform through a Python bridge on the laptop,
-- which kept a station token in its config file. The page now reads the board over
-- USB serial itself, so the browser needs the same token - and a token compiled
-- into the bundle of a public page is a published credential.
--
-- So the token is fetched at connect time from the database, by the signed-in
-- console admin, for one station identifier. It lives in the page's memory only:
-- never in storage, never in the bundle, never in the repo.
--
-- What it returns
--   {"success": true,  "data": {"station": "station-radar", "token": "st_..."}}
--   {"success": false, "error": "no active station token for this station"}
-- and it raises 28000 for an anonymous caller, 42501 for a signed-in user who is
-- not an admin or analyst, 22023 for an empty station identifier.
--
-- A note on tenancy: public.station_tokens carries no tenant column (it is the
-- device route, one row per board), so the guard here is the caller's role in the
-- console plus the station identifier itself. When station_tokens grows a
-- tenant_id, this function should filter on public.current_tenant_id() too.

begin;

create or replace function public.station_serial_token(p_station text)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $fn$
declare
  v_token   text;
  v_station text;
begin
  if auth.uid() is null then
    raise exception 'sign in required' using errcode = '28000';
  end if;
  if not public.is_admin_or_analyst() then
    raise exception 'admin or analyst only' using errcode = '42501';
  end if;
  if p_station is null or btrim(p_station) = '' then
    raise exception 'station identifier is required' using errcode = '22023';
  end if;

  select t.token, t.station
    into v_token, v_station
    from public.station_tokens t
   where t.active
     and t.station = btrim(p_station)
   order by t.last_seen_at desc nulls last, t.created_at desc
   limit 1;

  if v_token is null then
    return jsonb_build_object(
      'success', false,
      'error', 'no active station token for this station'
    );
  end if;

  return jsonb_build_object(
    'success', true,
    'data', jsonb_build_object('station', v_station, 'token', v_token)
  );
end $fn$;

revoke all on function public.station_serial_token(text) from public, anon;
grant execute on function public.station_serial_token(text) to authenticated;

commit;
