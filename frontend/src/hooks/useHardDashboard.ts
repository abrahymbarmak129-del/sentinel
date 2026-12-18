import { useCallback, useEffect, useRef, useState } from 'react';
import { supabase } from '@/lib/supabase';
import type { HardwareDevice, SecurityEvent } from '@/types';

/**
 * The Hard Dashboard reads the three physical stations of the platform and the
 * state of the alert chain that carries their events.
 *
 * Every value here is read from the database. Nothing on this page is a demo
 * row: a station that has not sent a heartbeat is reported as not connected,
 * and a Telegram message that was never configured is reported as skipped.
 */

export type StationRoleName = 'display' | 'physical' | 'vault';

export interface StationRole {
  id: string;
  role: StationRoleName;
  station_identifier: string;
  label: string | null;
  updated_at: string;
}

export interface StationClassification {
  predicted_category: string;
  confidence_score: number | string;
  model_name?: string | null;
}

export type StationEvent = SecurityEvent & {
  attack_classifications?: StationClassification[] | null;
};

export interface AlertDelivery {
  id: string;
  event_id: string | null;
  channel: string;
  status: string;
  detail: string | null;
  request_id: number | null;
  created_at: string;
  status_code: number | null;
  timed_out: boolean | null;
  error_msg: string | null;
  effective_status: string;
}

export interface TelegramStatus {
  token_saved: boolean;
  chat_id_set: boolean;
  chat_id: string | null;
  enabled: boolean;
  last_delivery: { status: string; status_code: number | null; detail: string | null; at: string } | null;
}

/** A station is connected only while its heartbeat is fresh. The stored
 *  `status` column is not used: it said "online" for a board that had been
 *  quiet for six days. */
export const HEARTBEAT_FRESH_MS = 120_000;

export function heartbeatAgeMs(device: HardwareDevice | undefined, now: number): number | null {
  if (!device?.last_heartbeat_at) return null;
  const at = new Date(device.last_heartbeat_at).getTime();
  if (Number.isNaN(at)) return null;
  return Math.max(0, now - at);
}

export function isStationConnected(device: HardwareDevice | undefined, now: number): boolean {
  const age = heartbeatAgeMs(device, now);
  return age !== null && age < HEARTBEAT_FRESH_MS;
}

/** Which station an event came from: the payload names it, the source is the fallback. */
export function eventStation(ev: StationEvent): string {
  const payload = (ev.raw_payload ?? {}) as Record<string, unknown>;
  return typeof payload.station === 'string' && payload.station ? payload.station : ev.source;
}

export function eventKind(ev: StationEvent): string | null {
  const payload = (ev.raw_payload ?? {}) as Record<string, unknown>;
  return typeof payload.event === 'string' ? payload.event : null;
}

export function useStationRoles() {
  const [data, setData] = useState<StationRole[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refetch = useCallback(async () => {
    const { data: rows, error: err } = await supabase.from('station_roles').select('*');
    if (err) {
      setError(err.message);
      setData([]);
    } else {
      setData((rows as StationRole[]) ?? []);
      setError(null);
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    refetch();
  }, [refetch]);

  return { data, loading, error, refetch };
}

/** Bind a station identifier to a role, or unbind it. Two writes: the role has
 *  one station, and a station plays one role. */
export async function bindStationRole(
  role: StationRoleName,
  stationIdentifier: string | null,
  updatedBy: string | null
): Promise<string | null> {
  const { error: clearRole } = await supabase.from('station_roles').delete().eq('role', role);
  if (clearRole) return clearRole.message;
  if (!stationIdentifier) return null;
  const { error: clearStation } = await supabase
    .from('station_roles')
    .delete()
    .eq('station_identifier', stationIdentifier);
  if (clearStation) return clearStation.message;
  const { error: insert } = await supabase
    .from('station_roles')
    .insert({ role, station_identifier: stationIdentifier, updated_by: updatedBy });
  return insert?.message ?? null;
}

export async function setTelegramChatId(chatId: string | null): Promise<string | null> {
  const { error } = await supabase
    .from('alert_channels')
    .update({ chat_id: chatId, updated_at: new Date().toISOString() })
    .eq('channel', 'telegram');
  return error?.message ?? null;
}

export async function setTelegramEnabled(enabled: boolean): Promise<string | null> {
  const { error } = await supabase
    .from('alert_channels')
    .update({ is_enabled: enabled, updated_at: new Date().toISOString() })
    .eq('channel', 'telegram');
  return error?.message ?? null;
}

export function useTelegramStatus(pollMs = 10000) {
  const [state, setState] = useState<TelegramStatus | null>(null);
  const [loading, setLoading] = useState(true);

  const refetch = useCallback(async () => {
    const { data, error } = await supabase.rpc('telegram_alert_status');
    if (!error && data) setState(data as TelegramStatus);
    setLoading(false);
  }, []);

  useEffect(() => {
    refetch();
    const timer = setInterval(refetch, pollMs);
    return () => clearInterval(timer);
  }, [refetch, pollMs]);

  return { status: state, loading, refetch };
}

export function useAlertDeliveries(limit = 25) {
  const [data, setData] = useState<AlertDelivery[]>([]);
  const [loading, setLoading] = useState(true);

  const refetch = useCallback(async () => {
    const { data: rows } = await supabase
      .from('alert_delivery_status')
      .select('*')
      .order('created_at', { ascending: false })
      .limit(limit);
    setData((rows as AlertDelivery[]) ?? []);
    setLoading(false);
  }, [limit]);

  useEffect(() => {
    refetch();
    const timer = setInterval(refetch, 5000);
    return () => clearInterval(timer);
  }, [refetch]);

  return { data, loading, refetch };
}

/** Station events, pushed the moment the row lands (realtime) with a five
 *  second timer behind it for when the socket drops. */
export function useStationEventsLive(limit = 40) {
  const [data, setData] = useState<StationEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const channelId = useRef(Math.random().toString(36).slice(2));

  const fetchData = useCallback(async () => {
    const { data: rows, error: err } = await supabase
      .from('security_events')
      .select('*, attack_classifications(predicted_category, confidence_score, model_name)')
      .like('source', 'station%')
      .order('detected_at', { ascending: false })
      .limit(limit);
    if (err) {
      setError(err.message);
    } else {
      setData((rows as StationEvent[]) ?? []);
      setError(null);
    }
    setLoading(false);
  }, [limit]);

  useEffect(() => {
    fetchData();
    const channel = supabase
      .channel(`hard-dashboard-${channelId.current}`)
      .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'security_events' }, () => fetchData())
      .subscribe();
    const timer = setInterval(fetchData, 5000);
    const onVisible = () => {
      if (document.visibilityState === 'visible') fetchData();
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      void supabase.removeChannel(channel);
      clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [fetchData]);

  return { data, loading, error, refetch: fetchData };
}
