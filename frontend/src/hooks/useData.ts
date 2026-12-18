import { useEffect, useState, useCallback, useRef } from 'react';
import { supabase } from '@/lib/supabase';
import { HEARTBEAT_FRESH_MS } from '@/lib/stations';
import type {
  SecurityEvent,
  MonitoredAsset,
  HardwareDevice,
  SecurityIncident,
  AttackClassification,
  AiAgentAnalysis,
  AutomatedResponse,
  BlockedIp,
  WafEvent,
  WafRule,
  SensorReading,
  HardwareAlert,
  NotificationItem,
  SystemLog,
} from '@/types';

function useSupabaseQuery<T>(
  table: string,
  select: string,
  orderColumn: string,
  ascending: boolean = false,
  limit?: number
) {
  const [data, setData] = useState<T[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const fetchData = useCallback(async () => {
    setLoading(true);
    let query = supabase.from(table).select(select).order(orderColumn, { ascending });
    if (limit) query = query.limit(limit);
    const { data: result, error: err } = await query;
    if (err) {
      setError(err.message);
      setData([]);
    } else {
      setData((result as T[]) ?? []);
      setError(null);
    }
    setLoading(false);
  }, [table, select, orderColumn, ascending, limit]);

  useEffect(() => {
    fetchData();
  }, [fetchData]);

  return { data, loading, error, refetch: fetchData };
}

export function useSecurityEvents(limit?: number) {
  const query = useSupabaseQuery<SecurityEvent>('security_events', '*', 'detected_at', false, limit);
  // Realtime for the instant update, the timer for when the socket drops.
  useRealtimeRefresh('security_events', query.refetch);
  // The dashboard chart and the Recent events list read this, so they refresh
  // with the counters instead of freezing at the first load.
  useLiveRefresh(query.refetch);
  return query;
}

/** How often the dashboard re-reads the database on its own. */
export const LIVE_REFRESH_MS = 10000;

/** Re-run `fetch` on a timer and whenever the tab comes back into view. */
function useLiveRefresh(fetch: () => void) {
  useEffect(() => {
    const timer = setInterval(fetch, LIVE_REFRESH_MS);
    const onVisible = () => {
      if (document.visibilityState === 'visible') fetch();
    };
    document.addEventListener('visibilitychange', onVisible);
    window.addEventListener('focus', onVisible);
    return () => {
      clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisible);
      window.removeEventListener('focus', onVisible);
    };
  }, [fetch]);
}

/**
 * Re-run `fetch` the moment the database gets a new row.
 *
 * Supabase Realtime pushes an insert over the websocket, so a block that lands while
 * the page is open shows up in under a second instead of at the next timer tick.
 * The table has to be in the `supabase_realtime` publication for this to deliver
 * anything; see the setup steps. The timer in `useLiveRefresh` stays as the fallback
 * for when the socket drops or the publication is missing.
 *
 * Each call gets its own channel name: two components watching the same table must
 * not share one channel, or the first one to unmount would close it for both.
 */
function useRealtimeRefresh(table: string, refetch: () => void) {
  const channelId = useRef(Math.random().toString(36).slice(2));

  useEffect(() => {
    const channel = supabase
      .channel(`live-${table}-${channelId.current}`)
      .on('postgres_changes', { event: 'INSERT', schema: 'public', table }, () => refetch())
      .subscribe();
    return () => {
      void supabase.removeChannel(channel);
    };
  }, [table, refetch]);
}

export interface StationClassification {
  predicted_category: string;
  confidence_score: number | string;
  model_name?: string | null;
}

export type StationEvent = SecurityEvent & {
  attack_classifications?: StationClassification[] | null;
};

export function useStationEvents(limit?: number) {
  const [data, setData] = useState<StationEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const loadedRef = useRef(false);

  const fetchData = useCallback(async () => {
    if (!loadedRef.current) setLoading(true);
    const { data: result, error: err } = await supabase
      .from('security_events')
      .select('*, attack_classifications(predicted_category, confidence_score, model_name)')
      .like('source', 'station%')
      .order('detected_at', { ascending: false })
      .limit(limit ?? 20);
    if (err) {
      setError(err.message);
      setData([]);
    } else {
      setData((result as StationEvent[]) ?? []);
      setError(null);
    }
    loadedRef.current = true;
    setLoading(false);
  }, [limit]);

  useEffect(() => {
    fetchData();
  }, [fetchData]);

  useLiveRefresh(fetchData);

  return { data, loading, error, refetch: fetchData };
}

export function useMonitoredAssets() {
  return useSupabaseQuery<MonitoredAsset>('monitored_assets', '*', 'created_at', false);
}

export function useHardwareDevices() {
  return useSupabaseQuery<HardwareDevice>('hardware_devices', '*', 'created_at', false);
}

export function useSecurityIncidents(limit?: number) {
  return useSupabaseQuery<SecurityIncident>('security_incidents', '*', 'created_at', false, limit);
}

export function useClassifications(limit?: number) {
  return useSupabaseQuery<AttackClassification>('attack_classifications', '*', 'created_at', false, limit);
}

export function useAiAnalyses(limit?: number) {
  return useSupabaseQuery<AiAgentAnalysis>('ai_agent_analyses', '*', 'created_at', false, limit);
}

export function useAutomatedResponses(limit?: number) {
  return useSupabaseQuery<AutomatedResponse>('automated_responses', '*', 'created_at', false, limit);
}

export function useBlockedIps() {
  return useSupabaseQuery<BlockedIp>('blocked_ips', '*', 'created_at', false);
}

export function useWafEvents(limit?: number) {
  const query = useSupabaseQuery<WafEvent>('waf_events', '*', 'created_at', false, limit);
  // A WAF event used to need a page reload to appear. Now it arrives on the socket,
  // with the ten-second timer behind it.
  useRealtimeRefresh('waf_events', query.refetch);
  useLiveRefresh(query.refetch);
  return query;
}

export interface WafCounts {
  total: number;
  blocked: number;
  highCritical: number;
}

/**
 * Exact totals for the WAF cards.
 *
 * The cards used to print `events.length`, and the list is capped at the newest 100
 * rows, so the number stopped moving once the table passed 100 rows. These counts are
 * computed by the database (`count: 'exact', head: true`), so they keep counting.
 */
export function useWafCounts() {
  const [counts, setCounts] = useState<WafCounts>({ total: 0, blocked: 0, highCritical: 0 });
  const [loading, setLoading] = useState(true);

  const refetch = useCallback(async () => {
    const [total, blocked, highCritical] = await Promise.all([
      supabase.from('waf_events').select('*', { count: 'exact', head: true }),
      supabase.from('waf_events').select('*', { count: 'exact', head: true }).eq('action_taken', 'blocked'),
      supabase.from('waf_events').select('*', { count: 'exact', head: true }).in('severity', ['critical', 'high']),
    ]);
    setCounts({
      total: total.count ?? 0,
      blocked: blocked.count ?? 0,
      highCritical: highCritical.count ?? 0,
    });
    setLoading(false);
  }, []);

  useEffect(() => {
    refetch();
  }, [refetch]);

  useRealtimeRefresh('waf_events', refetch);
  useLiveRefresh(refetch);

  return { counts, loading, refetch };
}

export function useWafRules() {
  return useSupabaseQuery<WafRule>('waf_rules', '*', 'priority', true);
}

export function useSensorReadings(limit?: number) {
  return useSupabaseQuery<SensorReading>('sensor_readings', '*', 'recorded_at', false, limit);
}

export function useHardwareAlerts(limit?: number) {
  return useSupabaseQuery<HardwareAlert>('hardware_alerts', '*', 'created_at', false, limit);
}

export function useNotifications(limit?: number) {
  const { data, loading, error, refetch } = useSupabaseQuery<NotificationItem>(
    'notifications', '*', 'created_at', false, limit
  );
  return { data, loading, error, refetch };
}

export function useSystemLogs(limit?: number) {
  return useSupabaseQuery<SystemLog>('system_logs', '*', 'created_at', false, limit);
}

export function useDashboardStats() {
  const [stats, setStats] = useState({
    totalEvents: 0,
    criticalAlerts: 0,
    blockedIps: 0,
    activeAssets: 0,
    onlineDevices: 0,
    openIncidents: 0,
    eventsLoading: true,
  });

  const refetch = useCallback(async () => {
    setStats((s) => ({ ...s, eventsLoading: true }));
    const [events, critical, blocked, assets, devices, incidents] = await Promise.all([
      supabase.from('security_events').select('*', { count: 'exact', head: true }),
      supabase.from('security_events').select('*', { count: 'exact', head: true }).eq('severity', 'critical').neq('status', 'resolved'),
      supabase.from('blocked_ips').select('*', { count: 'exact', head: true }).eq('is_active', true),
      supabase.from('monitored_assets').select('*', { count: 'exact', head: true }).eq('status', 'active'),
      // Online means a heartbeat inside the freshness window, the same rule the
      // Hard Dashboard uses. Counting `status = 'online'` said one device was up
      // while its last heartbeat was six days old.
      supabase
        .from('hardware_devices')
        .select('*', { count: 'exact', head: true })
        .gte('last_heartbeat_at', new Date(Date.now() - HEARTBEAT_FRESH_MS).toISOString()),
      supabase.from('security_incidents').select('*', { count: 'exact', head: true }).neq('status', 'resolved'),
    ]);

    setStats({
      totalEvents: events.count ?? 0,
      criticalAlerts: critical.count ?? 0,
      blockedIps: blocked.count ?? 0,
      activeAssets: assets.count ?? 0,
      onlineDevices: devices.count ?? 0,
      openIncidents: incidents.count ?? 0,
      eventsLoading: false,
    });
  }, []);

  useEffect(() => {
    refetch();
  }, [refetch]);

  // The cards used to freeze at their first load, so a station event that
  // arrived later never showed up in the counters. Re-read on a timer, on a new
  // security event, and whenever the tab comes back into view.
  useRealtimeRefresh('security_events', refetch);
  useLiveRefresh(refetch);

  return { stats, refetch };
}
