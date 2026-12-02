-- ============================================================
-- Sentinel: تصليحات الأمان + الأدمن الوحيد — ملف واحد جاهز للّصق
-- ============================================================
-- خطوات الاستخدام (3 خطوات):
-- ١) افتح مشروعك في supabase.com ثم SQL Editor ثم New query.
-- ٢) الصق هذا الملف كله واضغط Run. آمن لو اتشغّل أكتر من مرة.
-- ٣) لو ظهر خطأ "base schema is missing" شغّل الأول ملف
--    20261123162353_create_security_platform_schema.sql من المشروع، وبعدها أعد تشغيل هذا الملف.
-- ============================================================

-- فحص الأساس: التأكد أن الجداول الأساسية موجودة قبل التصليحات
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='profiles')
     OR NOT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='hardware_devices') THEN
    RAISE EXCEPTION 'base schema is missing: run 20261123162353_create_security_platform_schema.sql first, then rerun this file';
  END IF;
END $$;

-- ======== الجزء 1: تصليحات الأمان (hardening) ========
-- Security and ingestion integrity follow-up.
-- This file is intentionally not applied as part of the local code change.

-- Avoid silently changing existing identifiers: stop with a clear diagnostic
-- if the unique key required for atomic heartbeat upsert cannot be established.
DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM public.hardware_devices
    GROUP BY station_identifier
    HAVING count(*) > 1
  ) THEN
    RAISE EXCEPTION 'Cannot create hardware_devices station_identifier uniqueness: duplicate station_identifier values exist. Resolve them manually, then rerun this migration.';
  END IF;
  IF EXISTS (
    SELECT 1 FROM public.attack_classifications
    WHERE confidence_score < 0 OR confidence_score > 1
  ) OR EXISTS (
    SELECT 1 FROM public.ai_agent_analyses
    WHERE confidence_score < 0 OR confidence_score > 1
  ) THEN
    RAISE EXCEPTION 'Cannot add confidence_score checks: existing classification or agent-analysis rows are outside [0,1]. Review and correct them manually, then rerun this migration.';
  END IF;
  IF EXISTS (
    SELECT 1 FROM public.waf_events
    WHERE action_taken NOT IN ('blocked', 'monitored', 'logged')
  ) THEN
    RAISE EXCEPTION 'Cannot add waf_events action_taken check: existing values are outside blocked, monitored, logged. Review and correct them manually, then rerun this migration.';
  END IF;
END $$;

-- The existing profile grants allowed users to set their own role. Keep reads,
-- but restrict self-service writes to identity/contact fields.
REVOKE INSERT, UPDATE ON TABLE public.profiles FROM authenticated;
GRANT INSERT (id, email, full_name) ON TABLE public.profiles TO authenticated;
GRANT UPDATE (email, full_name, updated_at) ON TABLE public.profiles TO authenticated;

DROP POLICY IF EXISTS "profiles_select_own_or_staff" ON public.profiles;
CREATE POLICY "profiles_select_own_or_staff" ON public.profiles
  FOR SELECT TO authenticated
  USING (auth.uid() = id OR public.is_admin_or_analyst());

DROP POLICY IF EXISTS "profiles_insert_self" ON public.profiles;
CREATE POLICY "profiles_insert_self" ON public.profiles
  FOR INSERT TO authenticated
  WITH CHECK (auth.uid() = id AND role = 'viewer'::user_role);

DROP POLICY IF EXISTS "profiles_update_own" ON public.profiles;
CREATE POLICY "profiles_update_own" ON public.profiles
  FOR UPDATE TO authenticated
  USING (auth.uid() = id)
  WITH CHECK (auth.uid() = id);

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'attack_classifications_confidence_score_range') THEN
    ALTER TABLE public.attack_classifications
      ADD CONSTRAINT attack_classifications_confidence_score_range
      CHECK (confidence_score >= 0 AND confidence_score <= 1);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ai_agent_analyses_confidence_score_range') THEN
    ALTER TABLE public.ai_agent_analyses
      ADD CONSTRAINT ai_agent_analyses_confidence_score_range
      CHECK (confidence_score >= 0 AND confidence_score <= 1);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'waf_events_action_taken_allowed') THEN
    ALTER TABLE public.waf_events
      ADD CONSTRAINT waf_events_action_taken_allowed
      CHECK (action_taken IN ('blocked', 'monitored', 'logged'));
  END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS hardware_devices_station_identifier_key
  ON public.hardware_devices (station_identifier);

-- Atomic heartbeat upsert with an explicit created/updated discriminator so
-- the existing API's 201 (created) / 200 (updated) response contract is kept.
CREATE OR REPLACE FUNCTION public.ingest_device_heartbeat(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_created boolean;
  v_data jsonb;
  v_station_identifier text;
BEGIN
  IF jsonb_typeof(p_payload) <> 'object' THEN
    RAISE EXCEPTION 'Heartbeat payload must be a JSON object' USING ERRCODE = '22023';
  END IF;

  v_station_identifier := NULLIF(btrim(p_payload ->> 'station_identifier'), '');
  IF v_station_identifier IS NULL THEN
    RAISE EXCEPTION 'station_identifier is required' USING ERRCODE = '22023';
  END IF;

  INSERT INTO public.hardware_devices (
    name, station_identifier, description, status, ip_address,
    firmware_version, last_heartbeat_at, updated_at
  ) VALUES (
    COALESCE(NULLIF(p_payload ->> 'name', ''), v_station_identifier),
    v_station_identifier,
    p_payload ->> 'description',
    COALESCE(p_payload ->> 'status', 'online')::public.device_status,
    p_payload ->> 'ip_address',
    p_payload ->> 'firmware_version',
    now(), now()
  )
  ON CONFLICT (station_identifier) DO UPDATE SET
    status = EXCLUDED.status,
    last_heartbeat_at = now(),
    ip_address = CASE WHEN p_payload ? 'ip_address' THEN EXCLUDED.ip_address ELSE hardware_devices.ip_address END,
    firmware_version = CASE WHEN p_payload ? 'firmware_version' THEN EXCLUDED.firmware_version ELSE hardware_devices.firmware_version END,
    updated_at = now()
  RETURNING (xmax = 0), to_jsonb(hardware_devices)
  INTO v_created, v_data;

  RETURN jsonb_build_object('created', v_created, 'data', v_data);
END;
$$;

REVOKE ALL ON FUNCTION public.ingest_device_heartbeat(jsonb) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ingest_device_heartbeat(jsonb) TO service_role;

-- ======== الجزء 2: الأدمن الوحيد (abrahymbarmak129@gmail.com) ========
-- Single-admin seed for the Sentinel platform (owner instruction, 2026-12-02):
-- abrahymbarmak129@gmail.com is the ONLY admin. No other account gets role 'admin'.
-- Apply AFTER the base schema and the hardening migration, only with the owner's access.

-- 1) Guard: nobody else can become admin, by any path (insert, update, service_role included).
CREATE OR REPLACE FUNCTION public.enforce_single_admin()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.role = 'admin' AND NEW.email <> 'abrahymbarmak129@gmail.com' THEN
    RAISE EXCEPTION 'single-admin policy: only the platform owner email can hold the admin role';
  END IF;
  IF NEW.email = 'abrahymbarmak129@gmail.com' THEN
    NEW.role := 'admin';  -- the owner always holds admin; cannot be demoted
  END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS profiles_enforce_single_admin ON public.profiles;
CREATE TRIGGER profiles_enforce_single_admin
  BEFORE INSERT OR UPDATE OF role ON public.profiles
  FOR EACH ROW EXECUTE FUNCTION public.enforce_single_admin();

-- 2) Seed: whenever the owner account exists in auth.users, its profile is admin.
--    Runs now (if the account already exists) and on any future profile insert for it.
UPDATE public.profiles p SET role = 'admin'
  FROM auth.users u WHERE u.id = p.id AND u.email = 'abrahymbarmak129@gmail.com';

CREATE OR REPLACE FUNCTION public.seed_owner_admin()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF NEW.email = 'abrahymbarmak129@gmail.com' THEN NEW.role := 'admin'; END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS profiles_seed_owner_admin ON public.profiles;
CREATE TRIGGER profiles_seed_owner_admin
  BEFORE INSERT ON public.profiles
  FOR EACH ROW EXECUTE FUNCTION public.seed_owner_admin();
