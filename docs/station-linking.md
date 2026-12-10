# Station to platform link

How the physical stations (ESP32) and the web platform talk to each other,
and what the dashboard shows as a result.

## What the dashboard shows

- **Banner on every page** (`PlatformModeBanner`, under the top bar): appears
  only when the platform is not in normal mode.
  - `SUSPECTED ATTACK · HUNTING` (amber): a station pressed EMERGENCY, or a
    suspected attack is being checked. Shown even when no attack event exists.
  - `PLATFORM IN MAINTENANCE` (red): a station pressed OFF.
- **Physical Security → Station events**: the newest `security_events` rows
  whose `source` starts with `station`, with severity, station id, the
  `raw_payload.event` kind (motion, wrong_code, access_granted, emergency...),
  the description and the time. This is the same table the alert chain
  (database webhook -> n8n -> Telegram) already fires on, so the board and the
  phone always agree.
- **Dashboard → Recent events** already lists `security_events`, so station
  events appear there too.

## Platform mode: one row, newest wins

There is no `platform_mode` table. The mode is stored as an append-only log
row, which keeps the change reversible and needs no schema migration:

```
system_logs
  level      'info' for normal, 'warning' for hunting / maintenance
  component  'platform_mode'
  action     'normal' | 'hunting' | 'maintenance'
  message    one line for humans
  details    {"mode": "...", "prev_mode": "...", "station": "station-2", "reason": "..."}
```

- The station writes it: `POST /rest/v1/system_logs` with the service key.
- The dashboard reads it: newest row where `component = 'platform_mode'`,
  polled every 5 s (`usePlatformMode`).
- Nothing else writes `component = 'platform_mode'`, so the newest row is the
  current state.

Mode changes:

| Station action | Row written | Banner |
| --- | --- | --- |
| EMERGENCY pressed | `mode=hunting`, `prev_mode` = the mode before | amber, hunting |
| OFF pressed | `mode=maintenance`, `prev_mode` = hunting or normal | red, maintenance |
| NORMAL pressed | `mode=prev_mode` from before OFF (normal or hunting) | hidden, or amber if a suspected attack was open |

Restoring by hand (station lost, power cut): insert a normal row in the
Supabase SQL editor.

```sql
insert into public.system_logs (level, component, action, message, details)
values ('info', 'platform_mode', 'normal',
        'Restored by hand from the dashboard',
        '{"mode":"normal","station":"manual"}'::jsonb);
```

## Endpoints the station uses (all already deployed)

| Purpose | Call |
| --- | --- |
| Register / heartbeat the station | `POST /functions/v1/ingest/device-heartbeat` |
| Report an event (motion, wrong code, alarm, emergency) | `POST /functions/v1/ingest/security-event` |
| Set the platform mode | `POST /rest/v1/system_logs` (service key, see above) |
| Read recent events for the graphs | `GET /rest/v1/security_events?...` |
| Read the newest high/critical event with its AI classification and automated response | `GET /rest/v1/security_events?...&severity=in.(high,critical)&order=detected_at.desc&limit=1` |

All of these use the same service key the station already has. The public anon
key cannot read these tables (RLS denies it), which is why the station holds
the service key and why the sketch must stay private.

## Not built yet

- A dashboard control to set the mode without the station. The board is the
  only writer today; the SQL above is the manual fallback.
- The AI step: nothing writes `attack_classifications` for a physical event
  yet, so the station's LCD shows the event's own category ("EV:") instead of
  an AI one ("AI:").
