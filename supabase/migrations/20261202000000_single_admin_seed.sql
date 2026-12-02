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
