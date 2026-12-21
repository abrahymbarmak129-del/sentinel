-- Radar Thertix: keep the radar's state-refresh rows quiet.
--
-- Why this file exists
-- --------------------
-- The radar station on the safe reports two kinds of row through the same
-- `station_event` route as the other stations:
--
--   presence       a body was detected. One row per episode. This one alerts.
--   presence_hold  somebody is still there, sent every 15 s so the dashboard can
--                  keep saying "presence" instead of falling back to clear while
--                  a person is standing in front of the sensor.
--
-- The alert fan-out from 20261218233000 runs on every station event and sends a
-- Telegram message for each one. With hold rows in the log that means a message
-- every 15 s for as long as somebody stands near the safe. This file adds one
-- condition: a hold row is written and visible, and it does not notify.
--
-- Nothing else changes: the site notification for a real detection, the Telegram
-- message for it, and the delivery trail all behave exactly as before.
--
-- Optional but recommended. Without it the radar page works; it just also rings
-- the phone on every hold.

begin;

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

  -- Radar Thertix: a `presence_hold` row is a state refresh, not an event.
  -- The body it describes already produced one `presence` row, one site
  -- notification and one Telegram message. Keep the row (the Radar Thertix page
  -- ages its state from it) but stay quiet, or somebody standing near the safe
  -- for a minute would ring the phone four times.
  if v_kind = 'presence_hold' then
    return new;
  end if;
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

-- The trigger itself is unchanged; it still calls this function.
commit;
