import { useEffect, useState, useCallback } from 'react';
import { supabase } from '@/lib/supabase';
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
  return useSupabaseQuery<SecurityEvent>('security_events', '*', 'detected_at', false, limit);
}

export function useStationEvents(limit?: number) {
  const [data, setData] = useState<SecurityEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const fetchData = useCallback(async () => {
    setLoading(true);
    const { data: result, error: err } = await supabase
      .from('security_events')
      .select('*')
      .like('source', 'station%')
      .order('detected_at', { ascending: false })
      .limit(limit ?? 20);
    if (err) {
      setError(err.message);
      setData([]);
    } else {
      setData((result as SecurityEvent[]) ?? []);
      setError(null);
    }
    setLoading(false);
  }, [limit]);

  useEffect(() => {
    fetchData();
  }, [fetchData]);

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
  return useSupabaseQuery<WafEvent>('waf_events', '*', 'created_at', false, limit);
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
      supabase.from('hardware_devices').select('*', { count: 'exact', head: true }).eq('status', 'online'),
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

  return { stats, refetch };
}
