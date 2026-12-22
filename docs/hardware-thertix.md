# Hardware Thertix

The physical side of the platform on one screen: the three stations, each on
its own panel, and the objects that move.

- **Console page**: `frontend/src/pages/HardwareThertixPage.tsx`, nav entry
  "Hardware Thertix" above Hard Dashboard.
- **Data**: `frontend/src/hooks/useHardwareThertix.ts` (heartbeat rule, radar
  presence rule, device polling).
- **Database**: `supabase/migrations/20261221220000_hardware_thertix_station_roles.sql`
  adds the roles `radar`, `helicopter`, `car_1` and `car_2` to `station_roles`.

## What the page shows, and how it decides

| Shown | Rule |
| --- | --- |
| `connected` | a heartbeat in `hardware_devices.last_heartbeat_at` inside 120 s |
| `not connected` | a station is bound to the role, and no heartbeat inside 120 s |
| `no station bound` | nothing is bound to that role yet |
| `not configured` | the role exists but the object itself is unknown (the cars) |
| `PRESENCE DETECTED` | a report from the radar station inside 20 s |
| `AREA CLEAR` | the radar is connected and nothing inside that 20 s |
| `RADAR NOT CONNECTED` | no heartbeat inside 120 s. The area is shown as **unknown**, never clear |

Holds (`raw_payload.event = "presence_hold"`) refresh the presence window and
are kept out of the detection list, so a person standing still keeps the area
occupied without filling the log with fake detections.

Nothing on the page is seeded: every row comes from `security_events` or
`hardware_devices`. The cars are empty slots on purpose.

## What each thing has to send

All three stations use the same device route (`supabase/migrations/20261210200000_station_device_route.sql`)
with their own token. Nothing new is needed for the radar.

**Heartbeat** — `POST /rest/v1/rpc/station_heartbeat`, every 20 s:

```json
{ "p_token": "st_...",
  "p_payload": { "station_identifier": "station-radar",
                 "name": "station-radar",
                 "firmware_version": "radar-v1",
                 "ip_address": "192.168.1.44",
                 "status": "online" } }
```

**Event** — `POST /rest/v1/rpc/station_event`:

```json
{ "p_token": "st_...",
  "p_payload": { "source": "station-radar",
                 "attack_category": "unauthorized_access",
                 "severity": "high",
                 "description": "Radar caught a body at the safe",
                 "raw_payload": { "station": "station-radar", "event": "presence", "value": 1 } } }
```

The console reads `raw_payload.station` to know which station an event belongs
to, and `raw_payload.event` only for display and for the hold rule. The radar's
event name does not have to be `presence`: any event from the bound radar
station counts as a detection. A hold must be named `presence_hold` to be
treated as one.

Binding: the page has a "bind station" dropdown per panel, so the radar is bound
to whatever identifier its board actually sends. No firmware edit is needed to
match a name.

## Radar firmware

The radar sketch is the short part of this build: one GPIO read and the two
POSTs above. Which pin and which sensor library depends on the module:

- **RCWL-0516** (microwave doppler, 3.3 V tolerant OUT): no library. Read the
  OUT pin; it goes HIGH for 2–3 s on movement. Wire OUT to a GPIO (e.g. 27),
  `pinMode(pin, INPUT)`, and post `presence` on the rising edge. It sees through
  thin walls and plastic, so mount it facing away from the walkway.
- **HC-SR501 / AM312 (PIR)**: also no library, but slower (2–7 s hold) and it
  needs a warm-up of 30–60 s after power-on. Post on the rising edge only, and
  set the jumper to non-retriggering (H) so it does not machine-gun events.

In both cases the hold is the same: while the input stays HIGH, post
`presence_hold` every 15 s, so the page does not flip to clear while a body is
still there.

## The helicopter

It is an actuator, not a sensor. The console would send it a command over IR,
which needs a bridge that does not exist yet: an ESP32 with an IR LED (through a
100–150 Ω resistor) pointed at the toy, plus a TSOP38238 receiver to learn the
remote's codes once. The page shows it as `no station bound` until such a board
heartbeats under a station identifier; binding it then makes the panel live.
Sending commands from the console is a separate feature and is not built.

## The two robot cars

He built them, and they are objects with a station of their own:

- **Fire car** (`car_1`) - the red two-deck chassis with the water cannon on top.
- **Cannon car** (`car_2`) - the same chassis, carrying the servo turret and its long barrel over a breadboard.

Each one is wired exactly like a station: one station identifier (the page suggests
`car-fire` and `car-cannon` while nothing is bound), a heartbeat every 20 s, and an
event whenever it does something worth recording. No code change is needed to bring
one online - flash it, let it heartbeat, and bind it on the page.

## The drawings

`frontend/src/components/HardwareGlyphs.tsx` holds one line drawing per thing:
display board, vault, radar, helicopter, fire car, cannon car. They are drawn on one
64x64 grid with a 2px stroke and `currentColor`, so every panel tints its own glyph
with its accent and the six read as one family at the 48px tile size.

## Running it

1. Apply the migration (Supabase SQL editor or `supabase db push`).
2. Build the frontend as usual (`npm run build`); the page is a normal route in
   the console, behind the same login.
3. Flash the radar sketch, insert its token row, bind `station-radar` to the
   Radar role on the page.

## The cable, without the bridge

The radar used to reach the platform through a Python bridge on the laptop. The
page can now do that job itself, over the USB cable, with Web Serial:

1. Plug the board in, open Radar Thertix (or the Radar panel on Hardware Thertix).
2. Press **Connect station** and pick the port. Chrome or Edge only, on the https
   page; the button has to be the click that asks, or the browser refuses.
3. The page opens the port at 115200 and reads the same lines the bridge read:
   `{"t":"radar",...}` goes to `radar_live_report`, `{"t":"hello"}` and
   `{"t":"hb"}` go to `station_heartbeat`, and `{"t":"hit","hit":true}` writes one
   `station_event` presence plus a `presence_hold` every 15 s while it stays true.
   Lines starting with `#` are debug text and are ignored.
4. The station token is fetched for the signed-in admin by `station_serial_token`
   and kept in memory. It is never in the bundle, never in storage, never in the
   repo. Without it the port opens and nothing is sent, and the panel says so.

The drawing still reads `radar_live` over Supabase, so the page shows the same
sweep whether the cable is in this computer or another one. The stream lives in
the tab: close it and the sweep goes stale and says so, which is the honest state -
a frozen beam and a stopped servo look identical.
