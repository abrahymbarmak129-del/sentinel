import type { Profile } from '@/types';

/**
 * Console access.
 *
 * Closed: the console requires a signed-in operator. The sign-in page, the auth
 * context and the sign-out menu are the real gate, and the database is the second
 * one: the anonymous role holds no read grant on the operational tables, so the
 * publishable key that ships in this bundle cannot pull data out on its own.
 *
 * OPEN_ACCESS=true is the old public-demo mode. It is kept for local previews only
 * and must not be built into a deployed bundle: it renders the console with a fixed
 * demo identity and no credential check.
 */
export const OPEN_ACCESS = false;

/** The identity the console shows while open access is on. */
export const DEMO_PROFILE: Profile = {
  id: '00000000-0000-0000-0000-000000000000',
  email: 'demo@thertix.local',
  full_name: 'Sentinel Demo',
  role: 'admin',
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
};
