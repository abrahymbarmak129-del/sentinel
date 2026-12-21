/*
  Thertix - Station 3  v1  (Radar Thertix)
  A presence radar on the safe. Every body it catches is reported to the
  Thertix / Sentinel platform, and the dashboard page "Radar Thertix" shows it
  live. This board has no screen and no buttons: it only senses and reports.

  ---------------------------------------------------------------------------
  WIRING  (RCWL-0516 radar module, the default in this sketch)
    Module VIN  -> ESP32 5V      (the RCWL-0516 wants 4-28 V; 3V3 is not enough)
    Module GND  -> ESP32 GND
    Module OUT  -> ESP32 GPIO 27 (also 3V3 on the module if your board has a
                                  3V3 pad; OUT is already 3.3 V safe)
    Optional: module CDS -> leave unconnected (that pin is for a light sensor)

  If your module is a PIR (HC-SR501 and friends) instead, see the SENSOR
  SECTION below: three lines change, nothing else.

  ---------------------------------------------------------------------------
  WHAT IT SENDS (rows in the platform's event log, source = station-radar)

    presence       once per episode, the moment a body is detected
                   severity medium, category unauthorized_access
    presence_hold  every 15 s while the body is still there, so the dashboard
                   can keep saying "presence" without inventing an event
                   severity low
    heartbeat      every 20 s, no event row: this is what makes the dashboard
                   call the station connected

  The dashboard treats a station with no heartbeat inside 120 s as NOT
  connected, and then says the area state is unknown instead of "clear".

  ---------------------------------------------------------------------------
  BEFORE UPLOADING, fill the CONFIG block:
    WIFI_SSID / WIFI_PASS  the 2.4 GHz network (the ESP32 cannot see 5 GHz)
    SUPA_URL               your project URL
    SUPA_ANON              Project Settings -> API -> the anon public key
    STATION_TOKEN          the device token from the station_tokens table.
                           Add one row for this board first:

                             insert into public.station_tokens (token, station)
                             values ('st_radar_<something random>', 'station-radar');

                           Whoever reads a filled-in copy can post events and
                           read the newest ones, so keep the filled copy off
                           GitHub and publish only this placeholder version.

  Libraries: none beyond the ESP32 board package (Wi-Fi + HTTPClient).
  Serial 115200 shows the Wi-Fi result and the HTTP status of every post.
  If a post fails the board keeps sensing; only that report is lost.
*/

#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>

// ==================== CONFIG - EDIT THESE =================================
const char* WIFI_SSID  = "PUT_WIFI_NAME_HERE";
const char* WIFI_PASS  = "PUT_WIFI_PASSWORD_HERE";

const char* SUPA_URL   = "https://YOUR-PROJECT.supabase.co";   // no trailing slash
const char* SUPA_ANON  = "PUT_SUPABASE_ANON_KEY_HERE";
const char* STATION_TOKEN = "PUT_STATION_TOKEN_HERE";
// ==========================================================================

const char* STATION_ID       = "station-radar";
const char* STATION_NAME     = "Radar Thertix (safe)";
const char* FIRMWARE_VERSION = "radar-1.0";

// ==================== SENSOR SECTION - CHANGE THESE 3 LINES ===============
// Default: RCWL-0516 microwave radar. OUT goes HIGH while it sees movement.
#define SENSOR_PIN          27
#define SENSOR_ACTIVE_HIGH  1        // RCWL-0516: 1.  A PIR module: also 1.
#define SENSOR_NAME         "rcwl-0516"

// For a PIR (HC-SR501) instead: same three lines, only the name changes —
//   #define SENSOR_PIN 27
//   #define SENSOR_ACTIVE_HIGH 1
//   #define SENSOR_NAME "hc-sr501"
// and wire the PIR to 5V/GND/OUT on the same pin. Two practical differences:
//   - a PIR has a 2-3 s warm-up after power-on where it reports HIGH on its own;
//     the sketch waits 30 s before trusting the first reading, which covers it;
//   - a PIR sees bodies in motion (and misses a person standing still), a
//     microwave radar sees a body that breathes. That is the whole difference
//     in what the dashboard will show.
// ==========================================================================

const unsigned long HEARTBEAT_MS     = 20000;  // heartbeat cadence
const unsigned long HOLD_REPOST_MS   = 15000;  // "still there" cadence
const unsigned long WARMUP_MS        = 30000;  // ignore the sensor at power-on
const unsigned long DEBOUNCE_MS      = 300;    // a stable reading for this long

bool sensorHigh        = false;
bool lastStable        = false;
unsigned long lastStableChangeAt = 0;
unsigned long lastHoldPostAt     = 0;
unsigned long lastHeartbeatAt    = 0;
unsigned long bootAt             = 0;

WiFiClientSecure secureClient;

// --------------------------- platform -------------------------------------

bool tokenMissing() {
  return strcmp(STATION_TOKEN, "PUT_STATION_TOKEN_HERE") == 0;
}

// One POST to a Supabase RPC. Returns the HTTP status, or a negative number.
int postRpc(const char* path, const char* body) {
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("   skipped: no Wi-Fi");
    return -1;
  }
  if (tokenMissing()) {
    Serial.println("   skipped: STATION_TOKEN not set");
    return -2;
  }

  String url = String(SUPA_URL) + path;
  HTTPClient http;
  http.setTimeout(6000);
  http.setConnectTimeout(6000);
  if (!http.begin(secureClient, url)) {
    Serial.println("   begin failed");
    return -3;
  }
  http.addHeader("Content-Type", "application/json");
  http.addHeader("apikey", SUPA_ANON);
  http.addHeader("Authorization", String("Bearer ") + SUPA_ANON);

  int code = http.POST((uint8_t*)body, strlen(body));
  if (code > 0 && code >= 300) {
    Serial.print("   platform said: ");
    Serial.println(http.getString().substring(0, 200));
  } else if (code < 0) {
    Serial.print("   connection failed: ");
    Serial.println(http.errorToString(code));
  }
  http.end();
  return code;
}

// One event row. `kind` is what the dashboard reads as raw_payload.event.
void postEvent(const char* kind, const char* severity, const char* category,
               const char* description) {
  Serial.print("[EVENT] ");
  Serial.print(kind);

  char body[600];
  snprintf(body, sizeof(body),
    "{\"p_token\":\"%s\",\"p_payload\":{\"source\":\"%s\",\"attack_category\":\"%s\","
    "\"severity\":\"%s\",\"status\":\"open\",\"description\":\"%s\",\"target_resource\":\"safe\","
    "\"raw_payload\":{\"station\":\"%s\",\"event\":\"%s\",\"sensor\":\"%s\",\"uptime_ms\":%lu}}}",
    STATION_TOKEN, STATION_ID, category, severity, description,
    STATION_ID, kind, SENSOR_NAME, (unsigned long)millis());

  int code = postRpc("/rest/v1/rpc/station_event", body);
  Serial.print(" -> HTTP ");
  Serial.println(code);
}

// Heartbeat: registers the board in hardware_devices and stamps
// last_heartbeat_at, which is what the dashboard calls "connected".
void postHeartbeat() {
  Serial.print("[HEARTBEAT]");

  String ip = (WiFi.status() == WL_CONNECTED) ? WiFi.localIP().toString() : String("");
  char body[600];
  snprintf(body, sizeof(body),
    "{\"p_token\":\"%s\",\"p_payload\":{\"station_identifier\":\"%s\",\"name\":\"%s\","
    "\"description\":\"Presence radar on the safe (%s)\",\"status\":\"online\","
    "\"firmware_version\":\"%s\",\"ip_address\":\"%s\"}}",
    STATION_TOKEN, STATION_ID, STATION_NAME, SENSOR_NAME, FIRMWARE_VERSION, ip.c_str());

  int code = postRpc("/rest/v1/rpc/station_heartbeat", body);
  Serial.print(" -> HTTP ");
  Serial.println(code);
}

void wifiConnect() {
  if (WiFi.status() == WL_CONNECTED) return;
  if (strcmp(WIFI_SSID, "PUT_WIFI_NAME_HERE") == 0) {
    Serial.println("Wi-Fi: name not set yet, skipping");
    return;
  }

  Serial.print("Wi-Fi: joining ");
  Serial.println(WIFI_SSID);
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);
  WiFi.begin(WIFI_SSID, WIFI_PASS);

  unsigned long started = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - started < 15000) {
    delay(250);
    Serial.print(".");
  }
  Serial.println();
  if (WiFi.status() == WL_CONNECTED) {
    Serial.print("Wi-Fi OK, address ");
    Serial.println(WiFi.localIP());
  } else {
    Serial.println("Wi-Fi failed. The radar keeps sensing and will retry.");
  }
}

// ------------------------------ setup / loop ------------------------------

void setup() {
  Serial.begin(115200);
  delay(300);
  Serial.println();
  Serial.println("Thertix radar station v1");
  Serial.print("sensor: ");
  Serial.println(SENSOR_NAME);

  pinMode(SENSOR_PIN, INPUT);   // RCWL-0516 drives OUT itself, no pull-up needed
  bootAt = millis();
  lastHeartbeatAt = 0;
  lastStableChangeAt = millis();

  secureClient.setInsecure();   // TLS without a certificate bundle
  wifiConnect();

  postHeartbeat();
  lastHeartbeatAt = millis();
}

void loop() {
  unsigned long now = millis();

  if (WiFi.status() != WL_CONNECTED) wifiConnect();

  // ---- sense -------------------------------------------------------------
  bool raw = digitalRead(SENSOR_PIN) == (SENSOR_ACTIVE_HIGH ? HIGH : LOW);

  if (raw != sensorHigh) {
    sensorHigh = raw;
    lastStableChangeAt = now;
  }

  bool pastWarmup = (now - bootAt) > WARMUP_MS;

  if (pastWarmup && sensorHigh != lastStable && (now - lastStableChangeAt) >= DEBOUNCE_MS) {
    lastStable = sensorHigh;

    if (lastStable) {
      // Episode start: this is the detection the dashboard shows and the alert
      // chain forwards.
      postEvent("presence", "medium", "unauthorized_access",
                "Presence detected at the safe (radar)");
      lastHoldPostAt = now;
    } else {
      Serial.println("[EVENT] presence ended (no row: the dashboard ages it out)");
    }
  }

  // ---- keep the state alive while somebody is standing there -------------
  if (pastWarmup && lastStable && (now - lastHoldPostAt) >= HOLD_REPOST_MS) {
    postEvent("presence_hold", "low", "other",
              "Presence still detected at the safe (radar)");
    lastHoldPostAt = now;
  }

  // ---- heartbeat ---------------------------------------------------------
  if (now - lastHeartbeatAt >= HEARTBEAT_MS) {
    postHeartbeat();
    lastHeartbeatAt = now;
  }

  delay(50);
}
