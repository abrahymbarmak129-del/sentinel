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

- The station writes it: `POST /rest/v1/rpc/station_mode` with the station
  device token (see below).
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

## The station device route and its token

A station used to hold the `service_role` key, which is the whole database.
It no longer does. The station carries one **device token** and calls six
Postgres functions (`supabase/migrations/20261210200000_station_device_route.sql`),
with the public anon key the dashboard already ships:

| Purpose | Call (POST, body carries `p_token`) |
| --- | --- |
| Report an event (motion, wrong code, alarm, emergency) | `POST /rest/v1/rpc/station_event` |
| Classify that event (this is what the LCD shows as "AI:") | `POST /rest/v1/rpc/station_classification` |
| Register / heartbeat the station | `POST /rest/v1/rpc/station_heartbeat` |
| Set the platform mode | `POST /rest/v1/rpc/station_mode` |
| Read recent events for the graph | `POST /rest/v1/rpc/station_events` |
| Read the newest high/critical event with its classification and response | `POST /rest/v1/rpc/station_latest` |

What the token can do, exactly:

- insert one `security_events` row, insert one `attack_classifications` row
  for an existing event, upsert its own `hardware_devices` heartbeat row,
  insert one `platform_mode` row into `system_logs`;
- read the newest 60 event timestamps and the newest high/critical event with
  its classification and response;
- nothing else: no read or write on any other table, no update, no delete, no
  auth, no user data. A wrong token gets `403`, and the token table itself is
  not readable with the anon key (`401`).

The token rows live in `public.station_tokens` and are deliberately **not** in
the migration, so a committed file never carries a credential. To revoke a
station:

```sql
update public.station_tokens set active = false where station = 'stations';
```

Every station then gets `403` on its next call. A new token is a new row plus
a reflash:

```sql
insert into public.station_tokens (token, station) values ('st_<new random>', 'stations');
```

The two sketches (station 1 v12, station 2 v3) ship with the token already
filled in, so only the Wi-Fi name and password are left to type. That also
means the sketch is no longer a secret: someone who reads it can post events
and read the event list, and nothing more.

## How a station event gets classified

The LCD says `AI:` when the event has a row in `attack_classifications` and
`EV:` when it does not. Two things write that row:

1. **The station itself, right after the event.** `POST /rest/v1/rpc/station_event`
   answers with the row it created, including its `id`. Station 2 takes that id
   and posts

   ```json
   { "event_id": "<id>", "predicted_category": "unauthorized_access",
     "confidence_score": 0.93, "model_name": "station-2-rules",
     "model_version": "1.0",
     "features": { "station": "station-2", "rule": "emergency_button" } }
   ```

   to `/rest/v1/rpc/station_classification`. The LCD flips to `AI:` on the next
   poll (8 s).

2. **The dashboard, as a backstop.** While the Physical Security page is open,
   any station event still unclassified after 15 s gets the same row, written
   by `useStationAutoClassify`. That covers station 1, manual test events, and
   a station whose second POST failed. The 15 s grace is what stops the two
   writers from doubling a row.

Both rows are written by a deterministic rule that carries the event's own
category with a confidence set by its severity (critical 0.94, high 0.88,
medium 0.75, low 0.62). `model_name` says `station-2-rules` /
`station-rule-engine`, so nobody reads the row as an LLM verdict. A real model
can replace either writer later without touching the LCD: it reads whatever
classification row is attached to the event.

## Live refresh

The dashboard re-reads the database every 10 s, and again whenever the tab
comes back into view: the six stat cards, the Station events list, the platform
mode banner and the AI Analysis lists. A station event shows up in the counters
within about 10 s of arriving, without a page reload.

## Not built yet

- A dashboard control to set the mode without the station. The board is the
  only writer today; the SQL above is the manual fallback.
- Nothing writes an `automated_responses` row for a physical event, so the LCD
  still goes from `VERIFYING...` to `BREACH DETECTED` at 90 s unless the event
  is resolved or a response is marked `executed`.

## Hard Dashboard: the three stations on one page

`frontend/src/pages/HardDashboardPage.tsx` shows the platform as the three
stations it is built from, and the chain that carries an event from a station
press to a phone.

| Station | Role name | What it is |
| --- | --- | --- |
| محطة العرض | `display` | The board: LCD, keypad, the verdict it shows |
| محطة الفيزيكال | `physical` | Motion, door and tamper sensing |
| الخزنة | `vault` | The safe: correct code, wrong code, forced opening |

### Which station is which

`public.station_roles` binds one `station_identifier` (the same string a
station sends as `raw_payload.station`, and the same one in
`hardware_devices.station_identifier`) to one role, per tenant. It is seeded
empty on purpose: nothing guesses which board is on the table. An admin binds
it from the card itself, and the card then reports that station only.

### Connected means a fresh heartbeat

The card does **not** read `hardware_devices.status`. It reads
`last_heartbeat_at` and calls a station connected only inside 120 seconds.
The status column said `online` for a board that had been quiet for six days,
and a green light for a dead station is worse than a red one. A role with no
binding says `no station bound`, never `connected`.

### The alert path, and what it is allowed to claim

A station event inserts into `security_events` (through `station_event` with
the device token). A trigger, `trg_station_alert_fanout`, then:

1. writes a `notifications` row, which is the alert on the site, and
2. posts to the Telegram Bot API through `pg_net`, from the database, so the
   message leaves whether or not anybody has the console open.

Each attempt is recorded in `public.alert_deliveries` and shown on the page
with the answer Telegram gave (`alert_delivery_status` joins `pg_net`'s
response log). The statuses are honest: `skipped` when no token or chat id is
set, `queued` until the HTTP answer arrives, `sent` only on HTTP 200, `failed`
otherwise.

### One bot token for the whole platform

The token is a single setting: the Supabase Vault secret named
`telegram_bot_token`. No committed file and no console field ever carries it;
the sender reads it at send time. The Cyctex bot uses the same secret name, so
one BotFather token serves both. The chat id is the only part set from the
console (`alert_channels.chat_id`), because a chat id is not a secret.

Until that secret exists, every station event is recorded with
`telegram · skipped` and the chain panel says `no bot token`. Nothing on the
page pretends a message went out.
