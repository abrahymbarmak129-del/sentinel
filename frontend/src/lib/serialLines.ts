/**
 * The board's lines, parsed.
 *
 * Station 3 prints one JSON object per line at 115200. This file is the whole
 * contract with the firmware, kept pure so it can be checked without a board, a
 * browser or a database:
 *
 *   {"t":"radar","a":78,"cm":37,"hit":true}    one reading per sweep step
 *   {"t":"hello","fw":"sweep-1"}               at boot
 *   {"t":"hb"}                                 every 20 s
 *   {"t":"hit","hit":true,"cm":31}             presence edge
 *   # anything                                 debug text, ignored
 *
 * Long names are accepted as well (`angle`, `distance_cm`, `range_cm`, `station`,
 * `firmware`) because the firmware and the old bridge used different keys, and a
 * board that prints either shape should work without a reflash.
 */

export interface SerialReading {
  station_identifier: string;
  angle: number | null;
  distance_cm: number | null;
  hit: boolean;
  range_cm: number | null;
  firmware?: string;
}

export interface SerialHeartbeat {
  station_identifier: string;
  name: string;
  status: 'online';
  firmware_version?: string;
}

export type SerialMessage =
  | { kind: 'reading'; reading: SerialReading }
  | { kind: 'heartbeat'; heartbeat: SerialHeartbeat }
  | { kind: 'hit'; hit: boolean; distanceCm: number | null }
  | { kind: 'junk'; text: string }
  | { kind: 'ignore' };

function num(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) return Math.round(value);
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Number(value);
    if (Number.isFinite(parsed)) return Math.round(parsed);
  }
  return null;
}

function str(value: unknown, max = 80): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed ? trimmed.slice(0, max) : null;
}

export function parseSerialLine(line: string, station: string): SerialMessage {
  const text = line.trim();
  if (!text || text.startsWith('#')) return { kind: 'ignore' };

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { kind: 'junk', text: text.slice(0, 160) };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { kind: 'junk', text: text.slice(0, 160) };
  }

  const obj = parsed as Record<string, unknown>;
  const kind = String(obj.t ?? obj.type ?? '').toLowerCase();
  const sid = str(obj.sid ?? obj.station ?? obj.station_identifier, 80) ?? station;
  const fw = str(obj.fw ?? obj.firmware ?? obj.firmware_version, 80);

  if (kind === 'radar') {
    return {
      kind: 'reading',
      reading: {
        station_identifier: sid,
        angle: num(obj.a ?? obj.angle),
        distance_cm: num(obj.cm ?? obj.distance_cm),
        hit: obj.hit === true || obj.hit === 'true',
        range_cm: num(obj.rng ?? obj.range ?? obj.range_cm),
        ...(fw ? { firmware: fw } : {}),
      },
    };
  }

  if (kind === 'hello' || kind === 'hb') {
    return {
      kind: 'heartbeat',
      heartbeat: {
        station_identifier: sid,
        name: str(obj.name, 80) ?? sid,
        status: 'online',
        ...(fw ? { firmware_version: fw } : {}),
      },
    };
  }

  if (kind === 'hit' || kind === 'presence') {
    const hit = obj.hit === undefined ? true : obj.hit === true || obj.hit === 'true';
    return { kind: 'hit', hit, distanceCm: num(obj.cm ?? obj.distance_cm) };
  }

  return { kind: 'junk', text: text.slice(0, 160) };
}
