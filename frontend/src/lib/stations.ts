import type { HardwareDevice } from '@/types';

/**
 * What "connected" means for a physical station.
 *
 * One rule for the whole console: a station is connected while its heartbeat is
 * fresh. The stored `hardware_devices.status` column is not used anywhere for
 * this, because it said "online" for a board that had been quiet for six days,
 * and a green light on a dead station is worse than a red one.
 */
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
