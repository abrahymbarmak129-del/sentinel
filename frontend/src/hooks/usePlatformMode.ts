import { useCallback, useEffect, useState } from 'react';
import { supabase } from '@/lib/supabase';

/**
 * The station buttons set the platform mode by writing one row to system_logs
 * with component = 'platform_mode'. The newest such row is the current mode.
 * Nothing else in the platform writes that component, so it is safe to read
 * the latest row as state.
 */
export type PlatformMode = 'normal' | 'hunting' | 'maintenance';

export interface PlatformModeState {
  mode: PlatformMode;
  changedAt: string | null;
  station: string | null;
  reason: string | null;
  loading: boolean;
}

const INITIAL: PlatformModeState = {
  mode: 'normal',
  changedAt: null,
  station: null,
  reason: null,
  loading: true,
};

export function usePlatformMode(pollMs = 5000) {
  const [state, setState] = useState<PlatformModeState>(INITIAL);

  const fetchMode = useCallback(async () => {
    const { data, error } = await supabase
      .from('system_logs')
      .select('action, message, details, created_at')
      .eq('component', 'platform_mode')
      .order('created_at', { ascending: false })
      .limit(1);

    if (error) {
      setState((s) => ({ ...s, loading: false }));
      return;
    }

    const row = data && data.length > 0 ? data[0] : null;
    if (!row) {
      setState({ ...INITIAL, loading: false });
      return;
    }

    const details = (row.details ?? {}) as Record<string, unknown>;
    const raw = typeof details.mode === 'string' ? details.mode : row.action;
    const mode: PlatformMode =
      raw === 'hunting' || raw === 'maintenance' ? raw : 'normal';

    setState({
      mode,
      changedAt: (row.created_at as string) ?? null,
      station: typeof details.station === 'string' ? details.station : null,
      reason:
        typeof details.reason === 'string'
          ? details.reason
          : (row.message as string) ?? null,
      loading: false,
    });
  }, []);

  useEffect(() => {
    fetchMode();
    const timer = setInterval(fetchMode, pollMs);
    return () => clearInterval(timer);
  }, [fetchMode, pollMs]);

  return state;
}
