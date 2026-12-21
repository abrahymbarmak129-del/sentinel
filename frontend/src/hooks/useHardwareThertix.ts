import { useCallback, useEffect, useState } from 'react';
import { supabase } from '@/lib/supabase';
import type { HardwareDevice } from '@/types';
import { isStationConnected } from '@/lib/stations';
import {
  bindStationRole,
  eventKind,
  eventStation,
  useAlertDeliveries,
  useStationEventsLive,
  useStationRoles,
  type StationEvent,
  type StationRole,
  type StationRoleName,
} from '@/hooks/useHardDashboard';

/**
 * Hardware Thertix reads the physical side of the platform: the three stations
 * (display board, vault, radar) and the objects that move (the cars and the
 * helicopter).
 *
 * The same rules as Hard Dashboard, in one place:
 *   - "connected" is a heartbeat inside HEARTBEAT_FRESH_MS, never the stored
 *     status column;
 *   - a station with no heartbeat is reported as not connected, and a radar
 *     that is not connected never reports the area as clear.
 */

/** How long a radar report keeps the area "presence detected". */
export const RADAR_PRESENCE_WINDOW_MS = 20_000;

/** The row a radar board sends while somebody keeps standing in front of it.
 *  It refreshes the presence state and is kept out of the detection list. */
export const RADAR_HOLD_KIND = 'presence_hold';

const DAY_MS = 24 * 60 * 60 * 1000;
const DEVICE_POLL_MS = 5000;

export type ThingState = 'connected' | 'down' | 'unbound' | 'unconfigured';

export interface RadarPresence {
  /** A report (detection or hold) inside the presence window. */
  detected: boolean;
  /** The newest report inside the window was a hold, so the body stayed. */
  holdActive: boolean;
  lastDetection: StationEvent | null;
  lastDetectionAt: string | null;
  lastHoldAt: string | null;
  /** Detections in the last 24 hours, holds excluded. */
  detections24h: number;
}

const NO_PRESENCE: RadarPresence = {
  detected: false,
  holdActive: false,
  lastDetection: null,
  lastDetectionAt: null,
  lastHoldAt: null,
  detections24h: 0,
};

export function isRadarHold(ev: StationEvent): boolean {
  return eventKind(ev) === RADAR_HOLD_KIND;
}

function atMs(ev: StationEvent | null): number | null {
  if (!ev) return null;
  const t = new Date(ev.detected_at).getTime();
  return Number.isNaN(t) ? null : t;
}

/**
 * Presence from the event log alone.
 *
 * Any report from the radar station inside the window is a detection: the board
 * does not have to agree with us on the name of the event, only on which station
 * it is. Holds count as a report, so a person standing still keeps the area
 * occupied, and they are never listed as a separate detection.
 */
export function radarPresence(
  events: StationEvent[],
  identifier: string | undefined,
  now: number
): RadarPresence {
  if (!identifier) return NO_PRESENCE;
  const mine = events.filter((ev) => eventStation(ev) === identifier);
  if (mine.length === 0) return NO_PRESENCE;

  const detections = mine.filter((ev) => !isRadarHold(ev));
  const holds = mine.filter(isRadarHold);
  const lastDetection = detections[0] ?? null;
  const lastHold = holds[0] ?? null;

  const detectionMs = atMs(lastDetection);
  const holdMs = atMs(lastHold);
  const newestMs =
    [detectionMs, holdMs]
      .filter((t): t is number => t !== null)
      .sort((a, b) => b - a)[0] ?? null;

  const detected = newestMs !== null && now - newestMs < RADAR_PRESENCE_WINDOW_MS;
  const holdActive =
    detected && holdMs !== null && holdMs === newestMs && detectionMs !== newestMs;

  return {
    detected,
    holdActive,
    lastDetection,
    lastDetectionAt: lastDetection?.detected_at ?? null,
    lastHoldAt: lastHold?.detected_at ?? null,
    detections24h: detections.filter((ev) => {
      const t = atMs(ev);
      return t !== null && now - t < DAY_MS;
    }).length,
  };
}

/** Devices, with the heartbeat read again every few seconds so a board that
 *  starts (or stops) reporting changes the page without a reload. */
function useDevicesLive(pollMs = DEVICE_POLL_MS) {
  const [data, setData] = useState<HardwareDevice[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refetch = useCallback(async () => {
    const { data: rows, error: err } = await supabase
      .from('hardware_devices')
      .select('*')
      .order('created_at', { ascending: false });
    if (err) {
      setError(err.message);
    } else {
      setData((rows as HardwareDevice[]) ?? []);
      setError(null);
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    refetch();
    const timer = setInterval(refetch, pollMs);
    const onVisible = () => {
      if (document.visibilityState === 'visible') refetch();
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [refetch, pollMs]);

  return { data, loading, error, refetch };
}

export function useHardwareThertix(eventLimit = 60) {
  const devices = useDevicesLive();
  const roles = useStationRoles();
  const events = useStationEventsLive(eventLimit);
  const deliveries = useAlertDeliveries(30);

  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  const stationOf = useCallback(
    (role: StationRoleName): StationRole | undefined => roles.data.find((r) => r.role === role),
    [roles.data]
  );

  const deviceOf = useCallback(
    (identifier: string | undefined): HardwareDevice | undefined =>
      identifier ? devices.data.find((d) => d.station_identifier === identifier) : undefined,
    [devices.data]
  );

  const eventsFor = useCallback(
    (identifier: string | undefined): StationEvent[] =>
      identifier ? events.data.filter((ev) => eventStation(ev) === identifier) : [],
    [events.data]
  );

  const stateOf = useCallback(
    (role: StationRoleName, configured = true): ThingState => {
      if (!configured) return 'unconfigured';
      const bound = roles.data.find((r) => r.role === role);
      if (!bound) return 'unbound';
      return isStationConnected(deviceOf(bound.station_identifier), now) ? 'connected' : 'down';
    },
    [roles.data, deviceOf, now]
  );

  const refetch = useCallback(() => {
    void devices.refetch();
    void roles.refetch();
    void events.refetch();
    void deliveries.refetch();
  }, [devices, roles, events, deliveries]);

  const bind = useCallback(
    async (role: StationRoleName, identifier: string | null, updatedBy: string | null) => {
      const err = await bindStationRole(role, identifier, updatedBy);
      await Promise.all([roles.refetch(), devices.refetch()]);
      return err;
    },
    [roles, devices]
  );

  return {
    devices: devices.data,
    roles: roles.data,
    events: events.data,
    deliveries: deliveries.data,
    loading: devices.loading || roles.loading || events.loading,
    error: devices.error ?? events.error ?? roles.error,
    now,
    stationOf,
    deviceOf,
    eventsFor,
    stateOf,
    refetch,
    bind,
  };
}
