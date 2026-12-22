import { useCallback, useEffect, useRef, useState } from 'react';
import { supabase } from '@/lib/supabase';
import { RADAR_STATION_ID } from '@/hooks/useRadar';
import { parseSerialLine } from '@/lib/serialLines';

/**
 * The USB cable instead of the bridge.
 *
 * Station 3 prints one JSON object per line at 115200 and has no network. Until
 * now a Python bridge on the laptop read those lines and posted them; that needed
 * a second program running next to the browser. This hook does the same job from
 * the page itself, with Web Serial: the browser opens the port, reads the lines
 * and posts them to the same RPCs the bridge called.
 *
 * What it writes, and nothing else:
 *   {"t":"radar",...}          radar_live_report    the sweep, newest reading wins
 *   {"t":"hello"|"hb",...}     station_heartbeat    what makes the page say connected
 *   {"t":"hit","hit":true}     station_event        presence once per episode,
 *                              plus presence_hold every 15 s while it stays true
 *
 * It never reads: the drawing still comes from `radar_live` over Supabase, so the
 * page shows the same thing whether the cable is in this computer or another one.
 * Lines starting with '#' are debug text and are ignored.
 *
 * Two honest limits, both shown on the page:
 *   - the stream lives in this tab. Close the tab and it stops; the sweep then
 *     goes stale and the panel says so instead of freezing on the last angle.
 *   - the station token comes from the database for the signed-in admin
 *     (station_serial_token) and is held in memory only. Without it the port opens
 *     but nothing is sent, and the page says which piece is missing.
 */

/* ------------------------------------------------------------------ */
/* Minimal Web Serial shapes. lib.dom does not always declare these.   */
/* ------------------------------------------------------------------ */

interface SerialPortInfo {
  usbVendorId?: number;
  usbProductId?: number;
}

interface SerialPortLike {
  readable: ReadableStream<Uint8Array> | null;
  open: (options: { baudRate: number; bufferSize?: number }) => Promise<void>;
  close: () => Promise<void>;
  getInfo: () => SerialPortInfo;
}

interface SerialLike {
  requestPort: (options?: { filters?: unknown[] }) => Promise<SerialPortLike>;
  getPorts: () => Promise<SerialPortLike[]>;
  addEventListener: (type: string, listener: (event: Event) => void) => void;
  removeEventListener: (type: string, listener: (event: Event) => void) => void;
}

function serialApi(): SerialLike | null {
  const nav = navigator as unknown as { serial?: SerialLike };
  return nav.serial && typeof nav.serial.requestPort === 'function' ? nav.serial : null;
}

/* ------------------------------------------------------------------ */
/* The contract with the board                                         */
/* ------------------------------------------------------------------ */

export const SERIAL_BAUD_RATE = 115200;

/** One presence report keeps the page saying "presence" for this long. */
export const SERIAL_HOLD_MS = 15_000;

/** The sweep wants where the servo is now, so readings are coalesced to this. */
export const SERIAL_READING_GAP_MS = 200;

/** No line for this long while the port is open means the board stopped talking. */
export const SERIAL_STALL_MS = 3_000;

export type SerialStatus =
  | 'unsupported'
  | 'idle'
  | 'connecting'
  | 'connected'
  | 'disconnected'
  | 'denied'
  | 'error';

export interface SerialCounts {
  readings: number;
  heartbeats: number;
  detections: number;
  holds: number;
  failures: number;
  junk: number;
}

export interface SerialStation {
  supported: boolean;
  status: SerialStatus;
  /** Vendor/product of the open port, e.g. "USB 1a86:7523", or null. */
  portLabel: string | null;
  /** A port the user already allowed on this computer (no picker needed). */
  knownPorts: number;
  /** Why the last attempt failed, in words a person can act on. */
  message: string | null;
  lastLineAt: number | null;
  lastLineText: string | null;
  /** Port is open but the board has gone quiet. */
  stalled: boolean;
  counts: SerialCounts;
  /** The station token is in memory, so writes can go out. */
  tokenReady: boolean;
  tokenError: string | null;
  now: number;
  connect: () => Promise<void>;
  disconnect: () => Promise<void>;
}

const EMPTY_COUNTS: SerialCounts = {
  readings: 0,
  heartbeats: 0,
  detections: 0,
  holds: 0,
  failures: 0,
  junk: 0,
};

function portLabelOf(port: SerialPortLike | null): string | null {
  if (!port) return null;
  try {
    const info = port.getInfo();
    if (info.usbVendorId || info.usbProductId) {
      const hex = (n?: number) => (n === undefined ? '----' : n.toString(16).padStart(4, '0'));
      return `USB ${hex(info.usbVendorId)}:${hex(info.usbProductId)}`;
    }
  } catch {
    /* some ports do not answer getInfo */
  }
  return 'the port you picked';
}

function str(value: unknown, max = 80): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed ? trimmed.slice(0, max) : null;
}

function readErrorName(err: unknown): string {
  if (err && typeof err === 'object' && 'name' in err) return String((err as { name: unknown }).name);
  return '';
}

function describeFailure(err: unknown): { status: SerialStatus; message: string } {
  const name = readErrorName(err);
  const raw = err instanceof Error ? err.message : String(err ?? '');
  if (name === 'NotFoundError') {
    return { status: 'idle', message: 'No port was chosen. Press connect again and pick the board.' };
  }
  if (name === 'SecurityError') {
    return {
      status: 'denied',
      message:
        'The browser refused the port. It has to be Chrome or Edge, on this https page, and the click has to be on the connect button itself. If the permission prompt was dismissed, try again and choose the port.',
    };
  }
  if (name === 'NetworkError' || name === 'InvalidStateError') {
    return {
      status: 'error',
      message: `The port could not be opened (${name}). It is usually another program holding it: close the Arduino serial monitor, the Python bridge, or any other tab using the board, then connect again.`,
    };
  }
  return { status: 'error', message: raw || `The port failed (${name || 'unknown error'}).` };
}

/**
 * The station token, for the signed-in admin only.
 *
 * It comes from the database on each connect (station_serial_token), lives in a
 * ref, and is never written to storage or to the bundle: a token in the repo would
 * be a credential in a public page.
 */
async function fetchStationToken(
  station: string
): Promise<{ token: string | null; error: string | null }> {
  const { data, error } = await supabase.rpc('station_serial_token', { p_station: station });
  if (error) {
    const missing = /could not find the function|does not exist|schema cache/i.test(error.message);
    return {
      token: null,
      error: missing
        ? 'the database has no station_serial_token function yet, so the page cannot fetch a station token'
        : `token lookup failed: ${error.message}`,
    };
  }
  const payload = data as unknown;
  if (typeof payload === 'string' && payload) return { token: payload, error: null };
  if (payload && typeof payload === 'object') {
    const obj = payload as Record<string, unknown>;
    const inner = obj.data && typeof obj.data === 'object' ? (obj.data as Record<string, unknown>) : obj;
    const token = str(inner.token, 200);
    if (token) return { token, error: null };
    const why = str(obj.error, 200) ?? str(inner.error, 200);
    return { token: null, error: why ?? 'no active station token is stored for this station' };
  }
  return { token: null, error: 'the token lookup returned nothing' };
}

export interface SerialOptions {
  /**
   * Called for every reading the board prints with `hit` true, as it arrives.
   * The cable sees every sweep step, so the page can mark the disc at full
   * resolution instead of whatever the 500 ms poll of `radar_live` happened to
   * catch.
   */
  onDetection?: (reading: { angle: number | null; distanceCm: number | null }) => void;
}

export function useSerialStation(
  station: string = RADAR_STATION_ID,
  options?: SerialOptions
): SerialStation {
  const [status, setStatus] = useState<SerialStatus>(() => (serialApi() ? 'idle' : 'unsupported'));
  const [portLabel, setPortLabel] = useState<string | null>(null);
  const [knownPorts, setKnownPorts] = useState(0);
  const [message, setMessage] = useState<string | null>(null);
  const [lastLineAt, setLastLineAt] = useState<number | null>(null);
  const [lastLineText, setLastLineText] = useState<string | null>(null);
  const [counts, setCounts] = useState<SerialCounts>(EMPTY_COUNTS);
  const [tokenReady, setTokenReady] = useState(false);
  const [tokenError, setTokenError] = useState<string | null>(null);
  const [now, setNow] = useState(() => Date.now());

  const portRef = useRef<SerialPortLike | null>(null);
  const readerRef = useRef<ReadableStreamDefaultReader<string> | null>(null);
  const tokenRef = useRef<string | null>(null);
  const closingRef = useRef(false);
  const hitRef = useRef(false);
  const holdTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const latestReadingRef = useRef<Record<string, unknown> | null>(null);
  const readingInFlightRef = useRef(false);
  const readingTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const holdInFlightRef = useRef(false);
  const lastHbAtRef = useRef(0);
  const onDetectionRef = useRef(options?.onDetection);
  useEffect(() => {
    onDetectionRef.current = options?.onDetection;
  }, [options?.onDetection]);

  const bump = useCallback((key: keyof SerialCounts, by = 1) => {
    setCounts((prev) => ({ ...prev, [key]: prev[key] + by }));
  }, []);

  const stopHold = useCallback(() => {
    if (holdTimerRef.current !== null) {
      clearInterval(holdTimerRef.current);
      holdTimerRef.current = null;
    }
  }, []);

  /* ---------------- writes: exactly the RPCs the bridge called ---------------- */

  const sendReading = useCallback(
    async (payload: Record<string, unknown>) => {
      const token = tokenRef.current;
      if (!token || readingInFlightRef.current) return;
      readingInFlightRef.current = true;
      const { error } = await supabase.rpc('radar_live_report', {
        p_token: token,
        p_payload: payload,
      });
      readingInFlightRef.current = false;
      if (error) bump('failures');
      else bump('readings');
    },
    [bump]
  );

  const sendHeartbeat = useCallback(
    async (payload: Record<string, unknown>) => {
      const token = tokenRef.current;
      if (!token) return;
      const { error } = await supabase.rpc('station_heartbeat', {
        p_token: token,
        p_payload: payload,
      });
      if (error) bump('failures');
      else bump('heartbeats');
    },
    [bump]
  );

  const sendPresence = useCallback(
    async (kind: 'presence' | 'presence_hold', extra: Record<string, unknown>) => {
      const token = tokenRef.current;
      if (!token) return;
      if (kind === 'presence_hold' && holdInFlightRef.current) return;
      if (kind === 'presence_hold') holdInFlightRef.current = true;
      const { error } = await supabase.rpc('station_event', {
        p_token: token,
        p_payload: {
          source: station,
          attack_category: 'unauthorized_access',
          severity: kind === 'presence' ? 'high' : 'low',
          status: 'open',
          description:
            kind === 'presence'
              ? 'Presence detected on the radar'
              : 'Presence still there (state refresh)',
          raw_payload: { station, event: kind, sensor: 'hc-sr04', ...extra },
        },
      });
      if (kind === 'presence_hold') holdInFlightRef.current = false;
      if (error) bump('failures');
      else bump(kind === 'presence' ? 'detections' : 'holds');
    },
    [bump, station]
  );

  /* ------------------------------ line parsing ------------------------------ */

  const handleLine = useCallback(
    (line: string) => {
      const message = parseSerialLine(line, station);
      if (message.kind === 'ignore') return;

      setLastLineAt(Date.now());
      setLastLineText(line.trim().slice(0, 160));

      if (message.kind === 'junk') {
        bump('junk');
        return;
      }

      if (message.kind === 'reading') {
        // Newest reading wins: the timer sends whatever arrived last.
        latestReadingRef.current = message.reading as unknown as Record<string, unknown>;
        if (message.reading.hit) {
          onDetectionRef.current?.({
            angle: message.reading.angle,
            distanceCm: message.reading.distance_cm,
          });
        }
        return;
      }

      if (message.kind === 'heartbeat') {
        // A board that printed faster than 2 s would flood the heartbeat route.
        if (Date.now() - lastHbAtRef.current < 2_000) return;
        lastHbAtRef.current = Date.now();
        void sendHeartbeat(message.heartbeat as unknown as Record<string, unknown>);
        return;
      }

      // A presence edge. The hold keeps the state fresh without inventing events.
      const extra = message.distanceCm === null ? {} : { distance_cm: message.distanceCm };
      if (message.hit && !hitRef.current) {
        hitRef.current = true;
        void sendPresence('presence', extra);
        stopHold();
        holdTimerRef.current = setInterval(() => {
          if (!hitRef.current) return;
          void sendPresence('presence_hold', extra);
        }, SERIAL_HOLD_MS);
      } else if (!message.hit && hitRef.current) {
        hitRef.current = false;
        stopHold();
      }
    },
    [bump, sendHeartbeat, sendPresence, station, stopHold]
  );

  /* ------------------------------- connect/disconnect ----------------------- */

  const disconnect = useCallback(async () => {
    closingRef.current = true;
    stopHold();
    hitRef.current = false;
    if (readingTimerRef.current !== null) {
      clearInterval(readingTimerRef.current);
      readingTimerRef.current = null;
    }
    try {
      await readerRef.current?.cancel();
    } catch {
      /* the reader may already be gone */
    }
    readerRef.current = null;
    try {
      await portRef.current?.close();
    } catch {
      /* closing a port that never opened is not an error worth showing */
    }
    portRef.current = null;
    tokenRef.current = null;
    setTokenReady(false);
    setStatus('disconnected');
    setMessage('Disconnected. The board keeps sweeping; the page will say the sweep has stalled.');
  }, [stopHold]);

  const connect = useCallback(async () => {
    const api = serialApi();
    if (!api) {
      setStatus('unsupported');
      setMessage('This browser has no Web Serial. Use Chrome or Edge on a computer with the board plugged in.');
      return;
    }
    if (portRef.current) return;

    closingRef.current = false;
    setStatus('connecting');
    setMessage(null);
    setCounts(EMPTY_COUNTS);

    // The picker must be called straight from the click, before any await.
    let port: SerialPortLike;
    try {
      port = await api.requestPort();
    } catch (err) {
      const failure = describeFailure(err);
      setStatus(failure.status);
      setMessage(failure.message);
      return;
    }

    setPortLabel(portLabelOf(port));

    // Token first: with no token the port would open and quietly send nothing.
    const { token, error: tokenWhy } = await fetchStationToken(station);
    tokenRef.current = token;
    setTokenReady(Boolean(token));
    setTokenError(token ? null : tokenWhy);

    try {
      await port.open({ baudRate: SERIAL_BAUD_RATE, bufferSize: 4096 });
    } catch (err) {
      const failure = describeFailure(err);
      setStatus(failure.status);
      setMessage(failure.message);
      return;
    }

    portRef.current = port;
    setStatus('connected');
    setMessage(
      token
        ? null
        : `Port open, but nothing is being sent: ${tokenWhy ?? 'no station token'}.`
    );

    // Newest reading wins: the timer sends whatever arrived since the last call.
    readingTimerRef.current = setInterval(() => {
      const reading = latestReadingRef.current;
      if (!reading) return;
      latestReadingRef.current = null;
      void sendReading(reading);
    }, SERIAL_READING_GAP_MS);

    const decoder = new TextDecoderStream();
    const closed = port.readable
      ? port.readable
          .pipeTo(decoder.writable as unknown as WritableStream<Uint8Array>)
          .catch(() => undefined)
      : Promise.resolve();
    const reader = decoder.readable.getReader();
    readerRef.current = reader;

    let buffer = '';
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += value;
        let cut = buffer.indexOf('\n');
        while (cut >= 0) {
          const line = buffer.slice(0, cut).replace(/\r$/, '');
          buffer = buffer.slice(cut + 1);
          if (line.trim()) handleLine(line);
          cut = buffer.indexOf('\n');
        }
        if (buffer.length > 8192) buffer = '';
      }
    } catch {
      /* a yanked cable lands here */
    }
    await closed;
    if (!closingRef.current) {
      // The board went away without the user pressing disconnect.
      portRef.current = null;
      stopHold();
      if (readingTimerRef.current !== null) {
        clearInterval(readingTimerRef.current);
        readingTimerRef.current = null;
      }
      setStatus('disconnected');
      setMessage('The board stopped answering on the cable. Plug it back in and connect again.');
    }
  }, [handleLine, sendReading, station, stopHold]);

  /* --------------------------------- effects -------------------------------- */

  useEffect(() => {
    const api = serialApi();
    if (!api) return;
    let alive = true;
    void api
      .getPorts()
      .then((ports) => {
        if (alive) setKnownPorts(ports.length);
      })
      .catch(() => undefined);

    const onDisconnect = () => {
      if (!portRef.current) return;
      portRef.current = null;
      stopHold();
      setStatus('disconnected');
      setMessage('The cable was unplugged. Plug it back in and connect again.');
    };
    api.addEventListener('disconnect', onDisconnect);
    return () => {
      alive = false;
      api.removeEventListener('disconnect', onDisconnect);
    };
  }, [stopHold]);

  useEffect(() => {
    const tick = setInterval(() => setNow(Date.now()), 1_000);
    return () => clearInterval(tick);
  }, []);

  // Leaving the page closes the port: the browser cannot keep the stream alive
  // without a tab, and a port left open would block the next connect.
  useEffect(() => {
    return () => {
      closingRef.current = true;
      stopHold();
      if (readingTimerRef.current !== null) clearInterval(readingTimerRef.current);
      void readerRef.current?.cancel().catch(() => undefined);
      void portRef.current?.close().catch(() => undefined);
      readerRef.current = null;
      portRef.current = null;
      tokenRef.current = null;
    };
  }, [stopHold]);

  const stalled =
    status === 'connected' && lastLineAt !== null && now - lastLineAt > SERIAL_STALL_MS;

  return {
    supported: status !== 'unsupported',
    status,
    portLabel,
    knownPorts,
    message,
    lastLineAt,
    lastLineText,
    stalled,
    counts,
    tokenReady,
    tokenError,
    now,
    connect,
    disconnect,
  };
}
