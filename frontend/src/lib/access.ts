import type { Profile } from '@/types';

/**
 * Open access.
 *
 * The dashboard is a public demo: it opens straight into the console with no
 * sign-in screen, no password and no account step. Data comes from the
 * publishable (anon) key, and row level security on the Supabase project
 * decides what an anonymous visitor may read and write.
 *
 * To put the password back, set OPEN_ACCESS to false. Nothing else changes:
 * the sign-in page, the auth context and the sign-out menu are all still here
 * and come back with that one flag.
 */
export const OPEN_ACCESS = true;

/** The identity the console shows while open access is on. */
export const DEMO_PROFILE: Profile = {
  id: '00000000-0000-0000-0000-000000000000',
  email: 'demo@thertix.local',
  full_name: 'Sentinel Demo',
  role: 'admin',
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
};
