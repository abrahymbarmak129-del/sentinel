import { useCallback, useEffect, useRef, useState } from 'react';
import { supabase } from '@/lib/supabase';
import { heartbeatAgeMs, isStationConnected } from '@/lib/stations';
import type { HardwareDevice, SecurityEvent } from '@/types';

/**
 * Radar Thertix: the presence radar mounted on the safe.
 *
 * The radar is a station like the other two. It reports to the same device
 * route (`station_event`), so its detections are rows in `security_events`
 * with `source = 'station-radar'` and `raw_payload.event` saying what kind of
 * report it was. Nothing here reads a table the other stations do not use.
 *
 * Two kinds of row come from it:
 *   presence       a body was detected (one row per episode, this is a detection)
 *   presence_hold  somebody is still there, sent every 15 s so the page can keep
 *                  saying "presence" without the radar inventing an event
 *
 * What the page may claim:
 *   - a station with no fresh heartbeat is NOT connected, and the area state is
 *     unknown. It is never shown as clear, because a dead sensor looks exactly
 *     like a quiet room.
 *   - "presence" means a presence report arrived inside the hold window below.
 *   - "clear" means the radar is connected and no presence report arrived inside
 *     the hold window.
 */

/** The station identifier the radar firmware sends (see station3_radar.ino). */
export const RADAR_STATION_ID = 'station-radar';

/** How long one presence report keeps the page saying "presence". */
export const PRESENCE_HOLD_MS = 20_000;

/**
 * The page re-reads the radar rows on this timer. Realtime (below) is what makes
 * a detection land in well under a second; this is the fallback for a dropped
 * socket or a table missing from the realtime publication.
 */
export const RADAR_POLL_MS = 2_000;

export type RadarState = 'presence' | 'clear' | 'offline';

export interface RadarData {
  /** Every radar row, newest first, holds included. */
  events: SecurityEvent[];
  /** Rows a human would call a detection (holds removed). */
  detections: SecurityEvent[];
  lastPresenceAt: string | null;
  lastDetectionAt: string | null;
  detectionsToday: number;
  device: HardwareDevice | null;
  connected: boolean;
  heartbeatAge: number | null;
  state: RadarState;
  /** Ticks once a second so the state ages out without a new row. */
  now: number;
  loading: boolean;
  error: string | null;
  refetch: () => void;
}

export function eventKind(ev: SecurityEvent): string | null {
  const payload = (ev.raw_payload ?? {}) as Record<string, unknown>;
  return typeof payload.event === 'string' ? payload.event : null;
}

/** The firmware also sends the module it is running, so the page can name it. */
export function eventSensor(ev: SecurityEvent): string | null {
  const payload = (ev.raw_payload ?? {}) as Record<string, unknown>;
  const sensor = payload.sensor;
  return typeof sensor === 'string' && sensor ? sensor : null;
}

/** A hold row keeps the state fresh; it is not a detection and never alerts. */
export function isHold(ev: SecurityEvent): boolean {
  return eventKind(ev) === 'presence_hold';
}

function isToday(iso: string, now: number): boolean {
  const at = new Date(iso);
  if (Number.isNaN(at.getTime())) return false;
  const today = new Date(now);
  return (
    at.getFullYear() === today.getFullYear() &&
    at.getMonth() === today.getMonth() &&
    at.getDate() === today.getDate()
  );
}

export function useRadarStation(limit = 40): RadarData {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [device, setDevice] = useState<HardwareDevice | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const loadedRef = useRef(false);

  const refetch = useCallback(async () => {
    if (!loadedRef.current) setLoading(true);

    const [eventsRes, deviceRes] = await Promise.all([
      supabase
        .from('security_events')
        .select('*')
        .like('source', 'station-radar%')
        .order('detected_at', { ascending: false })
        .limit(limit),
      supabase
        .from('hardware_devices')
        .select('*')
        .eq('station_identifier', RADAR_STATION_ID)
        .limit(1),
    ]);

    const firstError = eventsRes.error ?? deviceRes.error;
    if (firstError) {
      setError(firstError.message);
      setEvents([]);
      setDevice(null);
    } else {
      setEvents((eventsRes.data as SecurityEvent[]) ?? []);
      setDevice(((deviceRes.data as HardwareDevice[]) ?? [])[0] ?? null);
      setError(null);
    }
    loadedRef.current = true;
    setLoading(false);
  }, [limit]);

  useEffect(() => {
    void refetch();
  }, [refetch]);

  // A new row is pushed over the socket the moment the database gets it.
  // Each hook instance gets its own channel name so one unmount cannot close
  // another page's subscription.
  const channelId = useRef(Math.random().toString(36).slice(2));
  useEffect(() => {
    const channel = supabase
      .channel(`radar-presence-${channelId.current}`)
      .on(
        'postgres_changes',
        { event: 'INSERT', schema: 'public', table: 'security_events' },
        () => void refetch()
      )
      .subscribe();
    return () => {
      void supabase.removeChannel(channel);
    };
  }, [refetch]);

  // Fallback cadence, and the heartbeat check that decides "connected".
  useEffect(() => {
    const poll = setInterval(() => void refetch(), RADAR_POLL_MS);
    return () => clearInterval(poll);
  }, [refetch]);

  useEffect(() => {
    const tick = setInterval(() => setNow(Date.now()), 1_000);
    return () => clearInterval(tick);
  }, []);

  const detections = events.filter((ev) => !isHold(ev));
  const lastPresenceAt = events[0]?.detected_at ?? null;
  const lastDetectionAt = detections[0]?.detected_at ?? null;

  const connected = isStationConnected(device ?? undefined, now);
  const lastPresenceAge = lastPresenceAt ? now - new Date(lastPresenceAt).getTime() : Infinity;

  // Offline wins over everything: an unknown area is not a clear area.
  const state: RadarState = !connected
    ? 'offline'
    : lastPresenceAge < PRESENCE_HOLD_MS
      ? 'presence'
      : 'clear';

  return {
    events,
    detections,
    lastPresenceAt,
    lastDetectionAt,
    detectionsToday: detections.filter((ev) => isToday(ev.detected_at, now)).length,
    device,
    connected,
    heartbeatAge: heartbeatAgeMs(device ?? undefined, now),
    state,
    now,
    loading,
    error,
    refetch,
  };
}

/**
 * The live sweep.
 *
 * Station 3 is a servo sweeping 180 degrees with an ultrasonic sensor on it. It
 * has no Wi-Fi: the board prints one JSON line per reading on USB serial and the
 * laptop bridge writes the newest one into `radar_live` (see
 * 20261222070000_radar_live_sweep.sql). This hook reads that one row about twice
 * a second, which is enough for the beam to follow the servo without putting a
 * stream of angles into the event log.
 *
 * A reading older than LIVE_MS is not shown as current: the sweep stops moving
 * and the page says the bridge has gone quiet, because a frozen beam looks
 * exactly like a servo that is not turning.
 */

export const RADAR_SWEEP_POLL_MS = 500;
export const RADAR_SWEEP_LIVE_MS = 2000;

export interface RadarSweep {
  angle: number | null;
  distanceCm: number | null;
  hit: boolean;
  rangeCm: number | null;
  firmware: string | null;
  updatedAt: string | null;
  ageMs: number | null;
  /** A reading inside RADAR_SWEEP_LIVE_MS. */
  live: boolean;
  /** Nothing has ever been written for this station. */
  empty: boolean;
  loading: boolean;
  error: string | null;
}

export function useRadarSweep(
  identifier: string = RADAR_STATION_ID,
  pollMs: number = RADAR_SWEEP_POLL_MS
): RadarSweep {
  const [row, setRow] = useState<{
    angle: number | null;
    distance_cm: number | null;
    hit: boolean;
    range_cm: number | null;
    firmware: string | null;
    updated_at: string;
  } | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    let cancelled = false;

    async function read() {
      const { data, error: err } = await supabase
        .from('radar_live')
        .select('*')
        .eq('station_identifier', identifier)
        .limit(1);
      if (cancelled) return;
      if (err) {
        setError(err.message);
      } else {
        setRow((((data as typeof row[]) ?? [])[0]) ?? null);
        setError(null);
      }
      setLoading(false);
    }

    void read();
    const poll = setInterval(read, pollMs);
    const tick = setInterval(() => setNow(Date.now()), 250);
    return () => {
      cancelled = true;
      clearInterval(poll);
      clearInterval(tick);
    };
  }, [identifier, pollMs]);

  const updatedAt = row?.updated_at ?? null;
  const ageMs = updatedAt ? Math.max(0, now - new Date(updatedAt).getTime()) : null;

  return {
    angle: row?.angle ?? null,
    distanceCm: row?.distance_cm ?? null,
    hit: row?.hit ?? false,
    rangeCm: row?.range_cm ?? null,
    firmware: row?.firmware ?? null,
    updatedAt,
    ageMs,
    live: ageMs !== null && ageMs < RADAR_SWEEP_LIVE_MS,
    empty: !loading && !error && row === null,
    loading,
    error,
  };
}

/**
 * The trail of detections on the sweep disc.
 *
 * The beam shows where the servo is now. This keeps the places the sonar
 * actually found something, so a body that was seen at 40 degrees a few seconds
 * ago is still visible when the beam has swept past it. One mark per reading the
 * page received with `hit` true, at that reading's own timestamp.
 *
 * Two rules keep it honest:
 *   - marks come only from readings that arrived, never from the drawing;
 *   - they age out by themselves. A stalled stream leaves nothing behind, because
 *     a mark that never fades would look like a body that is still there.
 */

export interface TrailPoint {
  id: string;
  angle: number;
  distanceCm: number | null;
  at: number;
}

/** A mark is fully bright for this long, then fades. */
export const TRAIL_HOLD_MS = 2_000;

/** ...and is gone by this age. */
export const TRAIL_WINDOW_MS = 20_000;

/** Hard cap, so a fast stream cannot grow the array without bound. */
export const TRAIL_MAX = 120;

export interface DetectionTrail {
  points: TrailPoint[];
  add: (angle: number | null, distanceCm: number | null, at?: number) => void;
  now: number;
}

export function useDetectionTrail(source?: {
  angle: number | null;
  distanceCm: number | null;
  hit: boolean;
  updatedAt: string | null;
}): DetectionTrail {
  const [points, setPoints] = useState<TrailPoint[]>([]);
  const [now, setNow] = useState(() => Date.now());
  const counter = useRef(0);
  const lastReadingAt = useRef<string | null>(null);

  const add = useCallback((angle: number | null, distanceCm: number | null, at?: number) => {
    if (angle === null || !Number.isFinite(angle)) return;
    const when = at ?? Date.now();
    counter.current += 1;
    const point: TrailPoint = {
      id: `${when}-${counter.current}`,
      angle,
      distanceCm,
      at: when,
    };
    setPoints((prev) => {
      const next = [...prev, point];
      return next.length > TRAIL_MAX ? next.slice(next.length - TRAIL_MAX) : next;
    });
  }, []);

  // A new reading from the platform. The row is overwritten in place, so its
  // updated_at is what says "this is a reading I have not seen yet".
  useEffect(() => {
    const at = source?.updatedAt ?? null;
    if (!at || !source?.hit) return;
    if (lastReadingAt.current === at) return;
    lastReadingAt.current = at;
    const when = new Date(at).getTime();
    add(source.angle, source.distanceCm, Number.isNaN(when) ? Date.now() : when);
  }, [source?.updatedAt, source?.hit, source?.angle, source?.distanceCm, add]);

  useEffect(() => {
    const tick = setInterval(() => {
      const stamp = Date.now();
      setNow(stamp);
      setPoints((prev) =>
        prev.length && prev[0].at < stamp - TRAIL_WINDOW_MS
          ? prev.filter((p) => p.at >= stamp - TRAIL_WINDOW_MS)
          : prev
      );
    }, 250);
    return () => clearInterval(tick);
  }, []);

  return { points, add, now };
}
