/*
# AI-Powered Integrated Cybersecurity & Physical Security System — Core Schema

## Overview
Creates the foundational database schema for a unified security platform that combines
cybersecurity monitoring (WAF, attack detection, AI analysis) with physical security
monitoring (ESP32-based sensor stations).

## Tables Created
1. profiles — application user profiles (linked to auth.users), role (admin/analyst/viewer)
2. auth_sessions — records of active/recent authentication sessions
3. monitored_assets — applications and servers monitored for cyber threats
4. hardware_devices — registered ESP32 physical security stations
5. device_sensors — individual sensors attached to a hardware device
6. security_events — all incoming security events
7. attack_classifications — AI model classification of a security event
8. blocked_ips — IP addresses blocked by automation/WAF
9. blocked_sessions — sessions terminated by automation
10. ai_agent_analyses — AI agent analysis + recommended response
11. automated_responses — records of executed automated actions
12. waf_events — raw WAF request-level security events
13. waf_rules — WAF enforcement rules and status
14. sensor_readings — time-series sensor data from ESP32 devices
15. hardware_alerts — physical security alerts raised by devices
16. security_incidents — grouped/escalated incidents
17. notifications — user-facing alert notifications
18. system_logs — platform activity and audit log

## Enums
user_role, event_severity, attack_category, event_status, device_status,
sensor_type, response_type, response_status, notification_level, log_level

## Security
RLS enabled on every table. Sign-in app => policies scoped TO authenticated with
role checks via is_admin_or_analyst() helper. service_role granted on operational
tables for edge-function ingestion (WAF, AI, ESP32).
*/

-- =========================================================
-- ENUMS
-- =========================================================
DO $$ BEGIN
  CREATE TYPE user_role AS ENUM ('admin', 'analyst', 'viewer');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
  CREATE TYPE event_severity AS ENUM ('low', 'medium', 'high', 'critical');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
  CREATE TYPE attack_category AS ENUM (
    'brute_force', 'sql_injection', 'ddos', 'port_scanning',
    'suspicious_login', 'unauthorized_access', 'other'
  );
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
  CREATE TYPE event_status AS ENUM ('open', 'investigating', 'resolved', 'false_positive');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
  CREATE TYPE device_status AS ENUM ('online', 'offline', 'error', 'maintenance');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
  CREATE TYPE sensor_type AS ENUM ('motion', 'vibration', 'door', 'temperature', 'humidity', 'sound', 'gas', 'other');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
  CREATE TYPE response_type AS ENUM ('block_ip', 'terminate_session', 'raise_alert', 'isolate_asset', 'notify');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
  CREATE TYPE response_status AS ENUM ('pending', 'executed', 'failed', 'skipped');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
  CREATE TYPE notification_level AS ENUM ('info', 'warning', 'critical');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
  CREATE TYPE log_level AS ENUM ('info', 'warning', 'error', 'audit');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

-- =========================================================
-- PROFILES (must exist before is_admin_or_analyst helper)
-- =========================================================
CREATE TABLE IF NOT EXISTS public.profiles (
  id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  email text NOT NULL,
  full_name text,
  role user_role NOT NULL DEFAULT 'viewer',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE ON public.profiles TO authenticated;
GRANT SELECT, INSERT, UPDATE ON public.profiles TO service_role;

DROP POLICY IF EXISTS "profiles_select_own_or_staff" ON public.profiles;
CREATE POLICY "profiles_select_own_or_staff" ON public.profiles
  FOR SELECT TO authenticated
  USING (auth.uid() = id OR EXISTS (SELECT 1 FROM public.profiles p WHERE p.id = auth.uid() AND p.role IN ('admin','analyst')));

DROP POLICY IF EXISTS "profiles_insert_self" ON public.profiles;
CREATE POLICY "profiles_insert_self" ON public.profiles
  FOR INSERT TO authenticated
  WITH CHECK (auth.uid() = id);

DROP POLICY IF EXISTS "profiles_update_own" ON public.profiles;
CREATE POLICY "profiles_update_own" ON public.profiles
  FOR UPDATE TO authenticated
  USING (auth.uid() = id)
  WITH CHECK (auth.uid() = id);

-- =========================================================
-- HELPER: is_admin_or_analyst()
-- =========================================================
CREATE OR REPLACE FUNCTION public.is_admin_or_analyst()
RETURNS boolean
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.profiles
    WHERE profiles.id = auth.uid()
    AND profiles.role IN ('admin', 'analyst')
  );
$$;

REVOKE EXECUTE ON FUNCTION public.is_admin_or_analyst() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.is_admin_or_analyst() TO authenticated;

-- =========================================================
-- AUTH SESSIONS
-- =========================================================
CREATE TABLE IF NOT EXISTS public.auth_sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid REFERENCES auth.users(id) ON DELETE CASCADE,
  ip_address text,
  user_agent text,
  created_at timestamptz NOT NULL DEFAULT now(),
  ended_at timestamptz
);

ALTER TABLE public.auth_sessions ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON public.auth_sessions TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.auth_sessions TO service_role;

DROP POLICY IF EXISTS "auth_sessions_select_own_or_staff" ON public.auth_sessions;
CREATE POLICY "auth_sessions_select_own_or_staff" ON public.auth_sessions
  FOR SELECT TO authenticated
  USING (auth.uid() = user_id OR public.is_admin_or_analyst());

DROP POLICY IF EXISTS "auth_sessions_insert_own" ON public.auth_sessions;
CREATE POLICY "auth_sessions_insert_own" ON public.auth_sessions
  FOR INSERT TO authenticated
  WITH CHECK (auth.uid() = user_id);

-- =========================================================
-- MONITORED ASSETS
-- =========================================================
CREATE TABLE IF NOT EXISTS public.monitored_assets (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  asset_type text NOT NULL DEFAULT 'application',
  endpoint text,
  description text,
  status text NOT NULL DEFAULT 'active',
  last_seen_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.monitored_assets ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON public.monitored_assets TO authenticated;
GRANT SELECT, INSERT, UPDATE ON public.monitored_assets TO service_role;

DROP POLICY IF EXISTS "assets_select_all_auth" ON public.monitored_assets;
CREATE POLICY "assets_select_all_auth" ON public.monitored_assets
  FOR SELECT TO authenticated USING (true);

DROP POLICY IF EXISTS "assets_insert_staff" ON public.monitored_assets;
CREATE POLICY "assets_insert_staff" ON public.monitored_assets
  FOR INSERT TO authenticated WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "assets_update_staff" ON public.monitored_assets;
CREATE POLICY "assets_update_staff" ON public.monitored_assets
  FOR UPDATE TO authenticated USING (public.is_admin_or_analyst()) WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "assets_delete_staff" ON public.monitored_assets;
CREATE POLICY "assets_delete_staff" ON public.monitored_assets
  FOR DELETE TO authenticated USING (public.is_admin_or_analyst());

-- =========================================================
-- HARDWARE DEVICES (ESP32 stations)
-- =========================================================
CREATE TABLE IF NOT EXISTS public.hardware_devices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  station_identifier text NOT NULL,
  description text,
  status device_status NOT NULL DEFAULT 'offline',
  firmware_version text,
  ip_address text,
  last_heartbeat_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.hardware_devices ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON public.hardware_devices TO authenticated;
GRANT SELECT, INSERT, UPDATE ON public.hardware_devices TO service_role;

DROP POLICY IF EXISTS "devices_select_all_auth" ON public.hardware_devices;
CREATE POLICY "devices_select_all_auth" ON public.hardware_devices
  FOR SELECT TO authenticated USING (true);

DROP POLICY IF EXISTS "devices_insert_staff" ON public.hardware_devices;
CREATE POLICY "devices_insert_staff" ON public.hardware_devices
  FOR INSERT TO authenticated WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "devices_update_staff" ON public.hardware_devices;
CREATE POLICY "devices_update_staff" ON public.hardware_devices
  FOR UPDATE TO authenticated USING (public.is_admin_or_analyst()) WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "devices_delete_staff" ON public.hardware_devices;
CREATE POLICY "devices_delete_staff" ON public.hardware_devices
  FOR DELETE TO authenticated USING (public.is_admin_or_analyst());

-- =========================================================
-- DEVICE SENSORS
-- =========================================================
CREATE TABLE IF NOT EXISTS public.device_sensors (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id uuid NOT NULL REFERENCES public.hardware_devices(id) ON DELETE CASCADE,
  name text NOT NULL,
  sensor_type sensor_type NOT NULL DEFAULT 'other',
  unit text,
  is_active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.device_sensors ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON public.device_sensors TO authenticated;
GRANT SELECT, INSERT, UPDATE ON public.device_sensors TO service_role;

DROP POLICY IF EXISTS "sensors_select_all_auth" ON public.device_sensors;
CREATE POLICY "sensors_select_all_auth" ON public.device_sensors
  FOR SELECT TO authenticated USING (true);

DROP POLICY IF EXISTS "sensors_insert_staff" ON public.device_sensors;
CREATE POLICY "sensors_insert_staff" ON public.device_sensors
  FOR INSERT TO authenticated WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "sensors_update_staff" ON public.device_sensors;
CREATE POLICY "sensors_update_staff" ON public.device_sensors
  FOR UPDATE TO authenticated USING (public.is_admin_or_analyst()) WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "sensors_delete_staff" ON public.device_sensors;
CREATE POLICY "sensors_delete_staff" ON public.device_sensors
  FOR DELETE TO authenticated USING (public.is_admin_or_analyst());

-- =========================================================
-- SECURITY EVENTS
-- =========================================================
CREATE TABLE IF NOT EXISTS public.security_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  asset_id uuid REFERENCES public.monitored_assets(id) ON DELETE SET NULL,
  source text NOT NULL DEFAULT 'unknown',
  attack_category attack_category NOT NULL DEFAULT 'other',
  severity event_severity NOT NULL DEFAULT 'low',
  status event_status NOT NULL DEFAULT 'open',
  source_ip text,
  target_resource text,
  description text,
  raw_payload jsonb,
  detected_at timestamptz NOT NULL DEFAULT now(),
  created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.security_events ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON public.security_events TO authenticated;
GRANT SELECT, INSERT, UPDATE ON public.security_events TO service_role;

DROP POLICY IF EXISTS "events_select_all_auth" ON public.security_events;
CREATE POLICY "events_select_all_auth" ON public.security_events
  FOR SELECT TO authenticated USING (true);

DROP POLICY IF EXISTS "events_insert_staff" ON public.security_events;
CREATE POLICY "events_insert_staff" ON public.security_events
  FOR INSERT TO authenticated WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "events_update_staff" ON public.security_events;
CREATE POLICY "events_update_staff" ON public.security_events
  FOR UPDATE TO authenticated USING (public.is_admin_or_analyst()) WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "events_delete_staff" ON public.security_events;
CREATE POLICY "events_delete_staff" ON public.security_events
  FOR DELETE TO authenticated USING (public.is_admin_or_analyst());

CREATE INDEX IF NOT EXISTS idx_security_events_detected_at ON public.security_events (detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_severity ON public.security_events (severity);
CREATE INDEX IF NOT EXISTS idx_security_events_status ON public.security_events (status);
CREATE INDEX IF NOT EXISTS idx_security_events_category ON public.security_events (attack_category);

-- =========================================================
-- ATTACK CLASSIFICATIONS (AI Model output)
-- =========================================================
CREATE TABLE IF NOT EXISTS public.attack_classifications (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  event_id uuid NOT NULL REFERENCES public.security_events(id) ON DELETE CASCADE,
  predicted_category attack_category NOT NULL DEFAULT 'other',
  confidence_score numeric(5,4) NOT NULL DEFAULT 0.0,
  model_name text,
  model_version text,
  features jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.attack_classifications ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE ON public.attack_classifications TO authenticated;
GRANT SELECT, INSERT, UPDATE ON public.attack_classifications TO service_role;

DROP POLICY IF EXISTS "classifications_select_all_auth" ON public.attack_classifications;
CREATE POLICY "classifications_select_all_auth" ON public.attack_classifications
  FOR SELECT TO authenticated USING (true);

DROP POLICY IF EXISTS "classifications_insert_staff" ON public.attack_classifications;
CREATE POLICY "classifications_insert_staff" ON public.attack_classifications
  FOR INSERT TO authenticated WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "classifications_update_staff" ON public.attack_classifications;
CREATE POLICY "classifications_update_staff" ON public.attack_classifications
  FOR UPDATE TO authenticated USING (public.is_admin_or_analyst()) WITH CHECK (public.is_admin_or_analyst());

CREATE INDEX IF NOT EXISTS idx_classifications_event_id ON public.attack_classifications (event_id);

-- =========================================================
-- AI AGENT ANALYSES
-- =========================================================
CREATE TABLE IF NOT EXISTS public.ai_agent_analyses (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  event_id uuid NOT NULL REFERENCES public.security_events(id) ON DELETE CASCADE,
  agent_name text,
  agent_version text,
  threat_assessment text,
  recommended_action response_type NOT NULL DEFAULT 'notify',
  reasoning text,
  confidence_score numeric(5,4) NOT NULL DEFAULT 0.0,
  created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.ai_agent_analyses ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE ON public.ai_agent_analyses TO authenticated;
GRANT SELECT, INSERT, UPDATE ON public.ai_agent_analyses TO service_role;

DROP POLICY IF EXISTS "ai_agent_select_all_auth" ON public.ai_agent_analyses;
CREATE POLICY "ai_agent_select_all_auth" ON public.ai_agent_analyses
  FOR SELECT TO authenticated USING (true);

DROP POLICY IF EXISTS "ai_agent_insert_staff" ON public.ai_agent_analyses;
CREATE POLICY "ai_agent_insert_staff" ON public.ai_agent_analyses
  FOR INSERT TO authenticated WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "ai_agent_update_staff" ON public.ai_agent_analyses;
CREATE POLICY "ai_agent_update_staff" ON public.ai_agent_analyses
  FOR UPDATE TO authenticated USING (public.is_admin_or_analyst()) WITH CHECK (public.is_admin_or_analyst());

CREATE INDEX IF NOT EXISTS idx_ai_agent_event_id ON public.ai_agent_analyses (event_id);

-- =========================================================
-- AUTOMATED RESPONSES
-- =========================================================
CREATE TABLE IF NOT EXISTS public.automated_responses (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  event_id uuid REFERENCES public.security_events(id) ON DELETE SET NULL,
  analysis_id uuid REFERENCES public.ai_agent_analyses(id) ON DELETE SET NULL,
  response_type response_type NOT NULL,
  status response_status NOT NULL DEFAULT 'pending',
  target text,
  details jsonb,
  executed_by text NOT NULL DEFAULT 'automation_engine',
  executed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.automated_responses ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON public.automated_responses TO authenticated;
GRANT SELECT, INSERT, UPDATE ON public.automated_responses TO service_role;

DROP POLICY IF EXISTS "responses_select_all_auth" ON public.automated_responses;
CREATE POLICY "responses_select_all_auth" ON public.automated_responses
  FOR SELECT TO authenticated USING (true);

DROP POLICY IF EXISTS "responses_insert_staff" ON public.automated_responses;
CREATE POLICY "responses_insert_staff" ON public.automated_responses
  FOR INSERT TO authenticated WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "responses_update_staff" ON public.automated_responses;
CREATE POLICY "responses_update_staff" ON public.automated_responses
  FOR UPDATE TO authenticated USING (public.is_admin_or_analyst()) WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "responses_delete_staff" ON public.automated_responses;
CREATE POLICY "responses_delete_staff" ON public.automated_responses
  FOR DELETE TO authenticated USING (public.is_admin_or_analyst());

CREATE INDEX IF NOT EXISTS idx_responses_event_id ON public.automated_responses (event_id);
CREATE INDEX IF NOT EXISTS idx_responses_status ON public.automated_responses (status);

-- =========================================================
-- BLOCKED IPS
-- =========================================================
CREATE TABLE IF NOT EXISTS public.blocked_ips (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  ip_address text NOT NULL,
  reason text,
  related_event_id uuid REFERENCES public.security_events(id) ON DELETE SET NULL,
  blocked_by text NOT NULL DEFAULT 'automation_engine',
  is_active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz
);

ALTER TABLE public.blocked_ips ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON public.blocked_ips TO authenticated;
GRANT SELECT, INSERT, UPDATE ON public.blocked_ips TO service_role;

DROP POLICY IF EXISTS "blocked_ips_select_all_auth" ON public.blocked_ips;
CREATE POLICY "blocked_ips_select_all_auth" ON public.blocked_ips
  FOR SELECT TO authenticated USING (true);

DROP POLICY IF EXISTS "blocked_ips_insert_staff" ON public.blocked_ips;
CREATE POLICY "blocked_ips_insert_staff" ON public.blocked_ips
  FOR INSERT TO authenticated WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "blocked_ips_update_staff" ON public.blocked_ips;
CREATE POLICY "blocked_ips_update_staff" ON public.blocked_ips
  FOR UPDATE TO authenticated USING (public.is_admin_or_analyst()) WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "blocked_ips_delete_staff" ON public.blocked_ips;
CREATE POLICY "blocked_ips_delete_staff" ON public.blocked_ips
  FOR DELETE TO authenticated USING (public.is_admin_or_analyst());

CREATE INDEX IF NOT EXISTS idx_blocked_ips_ip ON public.blocked_ips (ip_address);
CREATE INDEX IF NOT EXISTS idx_blocked_ips_active ON public.blocked_ips (is_active);

-- =========================================================
-- BLOCKED SESSIONS
-- =========================================================
CREATE TABLE IF NOT EXISTS public.blocked_sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  session_identifier text NOT NULL,
  user_identifier text,
  reason text,
  related_event_id uuid REFERENCES public.security_events(id) ON DELETE SET NULL,
  terminated_by text NOT NULL DEFAULT 'automation_engine',
  created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.blocked_sessions ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON public.blocked_sessions TO authenticated;
GRANT SELECT, INSERT, UPDATE ON public.blocked_sessions TO service_role;

DROP POLICY IF EXISTS "blocked_sessions_select_all_auth" ON public.blocked_sessions;
CREATE POLICY "blocked_sessions_select_all_auth" ON public.blocked_sessions
  FOR SELECT TO authenticated USING (true);

DROP POLICY IF EXISTS "blocked_sessions_insert_staff" ON public.blocked_sessions;
CREATE POLICY "blocked_sessions_insert_staff" ON public.blocked_sessions
  FOR INSERT TO authenticated WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "blocked_sessions_update_staff" ON public.blocked_sessions;
CREATE POLICY "blocked_sessions_update_staff" ON public.blocked_sessions
  FOR UPDATE TO authenticated USING (public.is_admin_or_analyst()) WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "blocked_sessions_delete_staff" ON public.blocked_sessions;
CREATE POLICY "blocked_sessions_delete_staff" ON public.blocked_sessions
  FOR DELETE TO authenticated USING (public.is_admin_or_analyst());

-- =========================================================
-- WAF RULES (before waf_events due to FK)
-- =========================================================
CREATE TABLE IF NOT EXISTS public.waf_rules (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  description text,
  rule_type text NOT NULL DEFAULT 'custom',
  pattern text,
  action text NOT NULL DEFAULT 'block',
  is_enabled boolean NOT NULL DEFAULT true,
  priority integer NOT NULL DEFAULT 100,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.waf_rules ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON public.waf_rules TO authenticated;
GRANT SELECT, INSERT, UPDATE ON public.waf_rules TO service_role;

DROP POLICY IF EXISTS "waf_rules_select_all_auth" ON public.waf_rules;
CREATE POLICY "waf_rules_select_all_auth" ON public.waf_rules
  FOR SELECT TO authenticated USING (true);

DROP POLICY IF EXISTS "waf_rules_insert_staff" ON public.waf_rules;
CREATE POLICY "waf_rules_insert_staff" ON public.waf_rules
  FOR INSERT TO authenticated WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "waf_rules_update_staff" ON public.waf_rules;
CREATE POLICY "waf_rules_update_staff" ON public.waf_rules
  FOR UPDATE TO authenticated USING (public.is_admin_or_analyst()) WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "waf_rules_delete_staff" ON public.waf_rules;
CREATE POLICY "waf_rules_delete_staff" ON public.waf_rules
  FOR DELETE TO authenticated USING (public.is_admin_or_analyst());

-- =========================================================
-- WAF EVENTS
-- =========================================================
CREATE TABLE IF NOT EXISTS public.waf_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  request_method text,
  request_path text,
  source_ip text,
  matched_rule_id uuid REFERENCES public.waf_rules(id) ON DELETE SET NULL,
  rule_name text,
  action_taken text NOT NULL DEFAULT 'blocked',
  payload_sample text,
  severity event_severity NOT NULL DEFAULT 'medium',
  created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.waf_events ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE ON public.waf_events TO authenticated;
GRANT SELECT, INSERT, UPDATE ON public.waf_events TO service_role;

DROP POLICY IF EXISTS "waf_events_select_all_auth" ON public.waf_events;
CREATE POLICY "waf_events_select_all_auth" ON public.waf_events
  FOR SELECT TO authenticated USING (true);

DROP POLICY IF EXISTS "waf_events_insert_staff" ON public.waf_events;
CREATE POLICY "waf_events_insert_staff" ON public.waf_events
  FOR INSERT TO authenticated WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "waf_events_update_staff" ON public.waf_events;
CREATE POLICY "waf_events_update_staff" ON public.waf_events
  FOR UPDATE TO authenticated USING (public.is_admin_or_analyst()) WITH CHECK (public.is_admin_or_analyst());

CREATE INDEX IF NOT EXISTS idx_waf_events_created_at ON public.waf_events (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_waf_events_source_ip ON public.waf_events (source_ip);

-- =========================================================
-- SENSOR READINGS
-- =========================================================
CREATE TABLE IF NOT EXISTS public.sensor_readings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id uuid NOT NULL REFERENCES public.hardware_devices(id) ON DELETE CASCADE,
  sensor_id uuid REFERENCES public.device_sensors(id) ON DELETE SET NULL,
  sensor_type sensor_type NOT NULL DEFAULT 'other',
  value numeric(12,4) NOT NULL DEFAULT 0,
  unit text,
  is_alert boolean NOT NULL DEFAULT false,
  reading_metadata jsonb,
  recorded_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.sensor_readings ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE ON public.sensor_readings TO authenticated;
GRANT SELECT, INSERT, UPDATE ON public.sensor_readings TO service_role;

DROP POLICY IF EXISTS "readings_select_all_auth" ON public.sensor_readings;
CREATE POLICY "readings_select_all_auth" ON public.sensor_readings
  FOR SELECT TO authenticated USING (true);

DROP POLICY IF EXISTS "readings_insert_staff" ON public.sensor_readings;
CREATE POLICY "readings_insert_staff" ON public.sensor_readings
  FOR INSERT TO authenticated WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "readings_update_staff" ON public.sensor_readings;
CREATE POLICY "readings_update_staff" ON public.sensor_readings
  FOR UPDATE TO authenticated USING (public.is_admin_or_analyst()) WITH CHECK (public.is_admin_or_analyst());

CREATE INDEX IF NOT EXISTS idx_readings_device_time ON public.sensor_readings (device_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_readings_recorded_at ON public.sensor_readings (recorded_at DESC);

-- =========================================================
-- HARDWARE ALERTS
-- =========================================================
CREATE TABLE IF NOT EXISTS public.hardware_alerts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id uuid NOT NULL REFERENCES public.hardware_devices(id) ON DELETE CASCADE,
  sensor_id uuid REFERENCES public.device_sensors(id) ON DELETE SET NULL,
  alert_type text NOT NULL,
  severity event_severity NOT NULL DEFAULT 'medium',
  message text,
  value numeric(12,4),
  is_acknowledged boolean NOT NULL DEFAULT false,
  acknowledged_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  acknowledged_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.hardware_alerts ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE ON public.hardware_alerts TO authenticated;
GRANT SELECT, INSERT, UPDATE ON public.hardware_alerts TO service_role;

DROP POLICY IF EXISTS "hw_alerts_select_all_auth" ON public.hardware_alerts;
CREATE POLICY "hw_alerts_select_all_auth" ON public.hardware_alerts
  FOR SELECT TO authenticated USING (true);

DROP POLICY IF EXISTS "hw_alerts_insert_staff" ON public.hardware_alerts;
CREATE POLICY "hw_alerts_insert_staff" ON public.hardware_alerts
  FOR INSERT TO authenticated WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "hw_alerts_update_staff" ON public.hardware_alerts;
CREATE POLICY "hw_alerts_update_staff" ON public.hardware_alerts
  FOR UPDATE TO authenticated USING (public.is_admin_or_analyst()) WITH CHECK (public.is_admin_or_analyst());

CREATE INDEX IF NOT EXISTS idx_hw_alerts_created_at ON public.hardware_alerts (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_hw_alerts_device_id ON public.hardware_alerts (device_id);

-- =========================================================
-- SECURITY INCIDENTS
-- =========================================================
CREATE TABLE IF NOT EXISTS public.security_incidents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  title text NOT NULL,
  description text,
  severity event_severity NOT NULL DEFAULT 'medium',
  status event_status NOT NULL DEFAULT 'open',
  related_event_ids uuid[] DEFAULT '{}',
  assigned_to uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  resolved_at timestamptz
);

ALTER TABLE public.security_incidents ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON public.security_incidents TO authenticated;
GRANT SELECT, INSERT, UPDATE ON public.security_incidents TO service_role;

DROP POLICY IF EXISTS "incidents_select_all_auth" ON public.security_incidents;
CREATE POLICY "incidents_select_all_auth" ON public.security_incidents
  FOR SELECT TO authenticated USING (true);

DROP POLICY IF EXISTS "incidents_insert_staff" ON public.security_incidents;
CREATE POLICY "incidents_insert_staff" ON public.security_incidents
  FOR INSERT TO authenticated WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "incidents_update_staff" ON public.security_incidents;
CREATE POLICY "incidents_update_staff" ON public.security_incidents
  FOR UPDATE TO authenticated USING (public.is_admin_or_analyst()) WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "incidents_delete_staff" ON public.security_incidents;
CREATE POLICY "incidents_delete_staff" ON public.security_incidents
  FOR DELETE TO authenticated USING (public.is_admin_or_analyst());

CREATE INDEX IF NOT EXISTS idx_incidents_status ON public.security_incidents (status);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON public.security_incidents (severity);

-- =========================================================
-- NOTIFICATIONS
-- =========================================================
CREATE TABLE IF NOT EXISTS public.notifications (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid REFERENCES auth.users(id) ON DELETE CASCADE,
  level notification_level NOT NULL DEFAULT 'info',
  title text NOT NULL,
  message text,
  related_event_id uuid REFERENCES public.security_events(id) ON DELETE CASCADE,
  is_read boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.notifications ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON public.notifications TO authenticated;
GRANT SELECT, INSERT, UPDATE ON public.notifications TO service_role;

DROP POLICY IF EXISTS "notifications_select_own_or_staff" ON public.notifications;
CREATE POLICY "notifications_select_own_or_staff" ON public.notifications
  FOR SELECT TO authenticated
  USING (auth.uid() = user_id OR public.is_admin_or_analyst());

DROP POLICY IF EXISTS "notifications_insert_staff" ON public.notifications;
CREATE POLICY "notifications_insert_staff" ON public.notifications
  FOR INSERT TO authenticated WITH CHECK (public.is_admin_or_analyst());

DROP POLICY IF EXISTS "notifications_update_own_or_staff" ON public.notifications;
CREATE POLICY "notifications_update_own_or_staff" ON public.notifications
  FOR UPDATE TO authenticated
  USING (auth.uid() = user_id OR public.is_admin_or_analyst())
  WITH CHECK (auth.uid() = user_id OR public.is_admin_or_analyst());

DROP POLICY IF EXISTS "notifications_delete_staff" ON public.notifications;
CREATE POLICY "notifications_delete_staff" ON public.notifications
  FOR DELETE TO authenticated USING (public.is_admin_or_analyst());

CREATE INDEX IF NOT EXISTS idx_notifications_user_read ON public.notifications (user_id, is_read);

-- =========================================================
-- SYSTEM LOGS
-- =========================================================
CREATE TABLE IF NOT EXISTS public.system_logs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  level log_level NOT NULL DEFAULT 'info',
  component text NOT NULL DEFAULT 'platform',
  action text,
  message text NOT NULL,
  details jsonb,
  user_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.system_logs ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT ON public.system_logs TO authenticated;
GRANT SELECT, INSERT ON public.system_logs TO service_role;

DROP POLICY IF EXISTS "logs_select_all_auth" ON public.system_logs;
CREATE POLICY "logs_select_all_auth" ON public.system_logs
  FOR SELECT TO authenticated USING (true);

DROP POLICY IF EXISTS "logs_insert_staff" ON public.system_logs;
CREATE POLICY "logs_insert_staff" ON public.system_logs
  FOR INSERT TO authenticated WITH CHECK (public.is_admin_or_analyst());

CREATE INDEX IF NOT EXISTS idx_logs_created_at ON public.system_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_logs_level ON public.system_logs (level);
