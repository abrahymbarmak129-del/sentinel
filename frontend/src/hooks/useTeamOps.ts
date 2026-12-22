import { useCallback, useEffect, useState } from 'react';

/**
 * Red Team / Blue Team: the two sides, the honeypot they both work from, and
 * the exchange between them.
 *
 * Three sources, all real:
 *   - the honeypot sensor on his machine (its own control API, 127.0.0.1:8081),
 *     read straight from the browser so the page shows the sensor's own numbers
 *     or says plainly that it is not running;
 *   - the gateway's verdicts in `waf_events`, which is the red team firing and
 *     the blue team answering;
 *   - the model's classifications in `attack_classifications`.
 *
 * Nothing here invents a number: an unreachable sensor is reported as down, and
 * a table with no rows is reported as empty.
 */

/** The honeypot's control API. It sends Access-Control-Allow-Origin: *, and
 *  Chrome treats http://127.0.0.1 as trustworthy from an https page, so the
 *  deployed console can read the sensor running on his own laptop. */
export const HONEYPOT_BASE = 'http://127.0.0.1:8081';

export type HoneypotStatus = 'checking' | 'live' | 'offline' | 'token' | 'error';

export interface CountPair {
  key: string;
  count: number;
}

export interface HoneypotHealth {
  ok: boolean;
  name: string;
  version: string;
  events_total: number;
  log_dir: string;
  token_required: boolean;
  listeners: { service: string; port: number }[];
}

export interface HoneypotStats {
  total: number;
  unique_ips: number;
  rate_limited: number;
  last_hour: number;
  with_credentials: number;
  first_ts: string;
  last_ts: string;
  by_service: CountPair[];
  by_category: CountPair[];
  top_ips: CountPair[];
  top_paths: CountPair[];
  top_countries: CountPair[];
  top_agents: CountPair[];
  timeline: { hour: string; count: number }[];
}

export interface HoneypotState {
  status: HoneypotStatus;
  health: HoneypotHealth | null;
  stats: HoneypotStats | null;
  error: string | null;
  base: string;
  checkedAt: number | null;
  refetch: () => void;
}

/** One sensor check: health first, then the counters. */
export function useHoneypotSensor(pollMs = 5000): HoneypotState {
  const [status, setStatus] = useState<HoneypotStatus>('checking');
  const [health, setHealth] = useState<HoneypotHealth | null>(null);
  const [stats, setStats] = useState<HoneypotStats | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [checkedAt, setCheckedAt] = useState<number | null>(null);
  const [tick, setTick] = useState(0);

  const refetch = useCallback(() => setTick((n) => n + 1), []);

  useEffect(() => {
    let cancelled = false;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);

    async function probe() {
      try {
        const healthRes = await fetch(`${HONEYPOT_BASE}/api/health`, {
          signal: controller.signal,
          cache: 'no-store',
        });
        if (healthRes.status === 401 || healthRes.status === 403) {
          if (cancelled) return;
          setStatus('token');
          setHealth(null);
          setStats(null);
          setError('the sensor asks for its control token');
          setCheckedAt(Date.now());
          return;
        }
        if (!healthRes.ok) throw new Error(`health answered ${healthRes.status}`);
        const healthBody = (await healthRes.json()) as HoneypotHealth;

        const statsRes = await fetch(`${HONEYPOT_BASE}/api/stats`, {
          signal: controller.signal,
          cache: 'no-store',
        });
        const statsBody = statsRes.ok ? ((await statsRes.json()) as HoneypotStats) : null;

        if (cancelled) return;
        setHealth(healthBody);
        setStats(statsBody);
        setStatus('live');
        setError(null);
        setCheckedAt(Date.now());
      } catch (err) {
        if (cancelled) return;
        setStatus('offline');
        setHealth(null);
        setStats(null);
        setError(err instanceof Error ? err.message : String(err));
        setCheckedAt(Date.now());
      } finally {
        clearTimeout(timer);
      }
    }

    void probe();
    const poll = setInterval(() => {
      setStatus((s) => (s === 'live' ? s : 'checking'));
      void probe();
    }, pollMs);

    return () => {
      cancelled = true;
      clearTimeout(timer);
      clearInterval(poll);
      controller.abort();
    };
  }, [pollMs, tick]);

  return { status, health, stats, error, base: HONEYPOT_BASE, checkedAt, refetch };
}
