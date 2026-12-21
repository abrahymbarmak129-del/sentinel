import { useMemo } from 'react';
import {
  Radar,
  Activity,
  Clock,
  Wifi,
  WifiOff,
  Radio,
  ShieldAlert,
  Lock,
} from 'lucide-react';
import { SectionHeader } from '@/components/SectionHeader';
import { StatCard } from '@/components/StatCard';
import { LoadingState, EmptyState, ErrorState } from '@/components/States';
import { SeverityBadge } from '@/components/Badges';
import {
  useRadarStation,
  eventKind,
  eventSensor,
  RADAR_STATION_ID,
  PRESENCE_HOLD_MS,
} from '@/hooks/useRadar';
import { HEARTBEAT_FRESH_MS } from '@/lib/stations';
import { formatDateTime, timeAgo } from '@/lib/format';

/**
 * Radar Thertix.
 *
 * One page for the presence radar on the safe. It reads the same event log the
 * other stations write to, so a detection here is the same row the alert chain
 * sees, not a second copy.
 *
 * The page is deliberately blunt about what it does not know: with no fresh
 * heartbeat from the radar it says the radar is not connected, never "clear".
 */

const ACCENTS = {
  presence: '#f59e0b',
  clear: '#10b981',
  offline: '#ef4444',
} as const;

export function RadarPage() {
  const radar = useRadarStation(40);
  const {
    detections,
    lastDetectionAt,
    detectionsToday,
    device,
    connected,
    heartbeatAge,
    state,
    now,
    loading,
    error,
  } = radar;

  const accent = ACCENTS[state];
  const newest = detections[0];
  const sensor = useMemo(() => {
    for (const ev of detections) {
      const s = eventSensor(ev);
      if (s) return s;
    }
    return device?.firmware_version ?? null;
  }, [detections, device]);

  const presenceSeconds = newest
    ? Math.max(0, Math.floor((now - new Date(newest.detected_at).getTime()) / 1000))
    : null;

  const title =
    state === 'presence'
      ? 'PRESENCE DETECTED'
      : state === 'clear'
        ? 'AREA CLEAR'
        : 'RADAR NOT CONNECTED';

  const subtitle =
    state === 'presence'
      ? `A body is in front of the safe. Newest report ${timeAgo(newest!.detected_at)}.`
      : state === 'clear'
        ? detections.length === 0
          ? 'The radar is connected and has not reported a body yet.'
          : `The radar is connected and has not reported a body in the last ${Math.round(PRESENCE_HOLD_MS / 1000)} s.`
        : heartbeatAge === null
          ? `No heartbeat has ever arrived from ${RADAR_STATION_ID}. The area state is unknown, not clear.`
          : `No heartbeat from ${RADAR_STATION_ID} for ${Math.round(heartbeatAge / 1000)} s. The area state is unknown, not clear.`;

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Radar Thertix"
        description="Presence radar on the safe — what it is reporting right now, and every body it caught"
        icon={<Radar size={20} />}
        actions={
          <div className="flex items-center gap-2">
            <span className="text-[10px] font-mono text-[#5a6a82] border border-border-subtle rounded px-2 py-1">
              {RADAR_STATION_ID}
            </span>
            <div
              className="flex items-center gap-2 px-3 py-1.5 rounded-lg border"
              style={{
                borderColor: `${connected ? '#10b981' : '#ef4444'}33`,
                backgroundColor: `${connected ? '#10b981' : '#ef4444'}14`,
              }}
            >
              <span
                className={`w-2 h-2 rounded-full ${connected ? 'animate-pulse-slow' : ''}`}
                style={{ backgroundColor: connected ? '#10b981' : '#ef4444' }}
              />
              <span
                className="text-xs font-medium"
                style={{ color: connected ? '#10b981' : '#ef4444' }}
              >
                {connected ? 'Live' : 'Offline'}
              </span>
            </div>
          </div>
        }
      />

      {error && <ErrorState message={error} />}

      {/* Current state: the one thing the page exists to answer. */}
      <div
        className="card p-6"
        style={{ borderColor: `${accent}55`, background: `linear-gradient(135deg, ${accent}12 0%, var(--bg-surface) 45%, var(--bg-elevated) 100%)` }}
      >
        <div className="grid grid-cols-1 lg:grid-cols-[1fr_auto] gap-6 items-center">
          <div className="min-w-0">
            <div className="flex items-center gap-3 mb-2">
              {state === 'presence' ? (
                <ShieldAlert size={22} style={{ color: accent }} />
              ) : state === 'clear' ? (
                <Lock size={22} style={{ color: accent }} />
              ) : (
                <WifiOff size={22} style={{ color: accent }} />
              )}
              <span className="text-[10px] font-semibold uppercase tracking-widest text-[#5a6a82]">
                Radar state
              </span>
            </div>

            <h2
              className="text-3xl font-bold tracking-tight"
              style={{ color: accent }}
            >
              {title}
            </h2>
            <p className="text-sm text-[#8b9bb4] mt-2 max-w-xl">{subtitle}</p>

            <div className="flex flex-wrap items-center gap-x-5 gap-y-2 mt-4 text-[11px] font-mono text-[#5a6a82]">
              <span>
                heartbeat{' '}
                <span className="text-[#8b9bb4]">
                  {heartbeatAge === null ? 'never' : `${Math.round(heartbeatAge / 1000)} s ago`}
                </span>
              </span>
              <span>
                newest report{' '}
                <span className="text-[#8b9bb4]">
                  {newest ? `${presenceSeconds} s ago` : 'none yet'}
                </span>
              </span>
              <span>
                holds for <span className="text-[#8b9bb4]">{Math.round(PRESENCE_HOLD_MS / 1000)} s</span>
              </span>
              <span>
                connected under <span className="text-[#8b9bb4]">{Math.round(HEARTBEAT_FRESH_MS / 1000)} s</span>
              </span>
            </div>
          </div>

          {/* Sweep. Turns amber and speeds up while a body is detected. */}
          <div className="justify-self-center lg:justify-self-end">
            <div className="relative" style={{ width: 170, height: 170 }}>
              {[0, 1, 2].map((i) => (
                <div
                  key={i}
                  className="absolute rounded-full"
                  style={{
                    inset: `${i * 16}%`,
                    border: `1px solid ${accent}${i === 0 ? '66' : '33'}`,
                  }}
                />
              ))}
              <div
                className="absolute inset-0 rounded-full animate-spin"
                style={{
                  background: `conic-gradient(from 0deg, ${accent}66, transparent 75deg)`,
                  animationDuration: state === 'presence' ? '1.4s' : '3.4s',
                  opacity: connected ? 1 : 0.25,
                }}
              />
              <div
                className="absolute rounded-full"
                style={{
                  inset: '46%',
                  backgroundColor: accent,
                  boxShadow: state === 'presence' ? `0 0 18px ${accent}` : 'none',
                }}
              />
              {state === 'presence' && (
                <div
                  className="absolute rounded-full animate-ping"
                  style={{ inset: '38%', backgroundColor: `${accent}55` }}
                />
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Counters */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          label="Detections today"
          value={loading ? '—' : detectionsToday}
          icon={<Activity size={20} />}
          accentColor="#00d4ff"
          subtitle="presence episodes"
        />
        <StatCard
          label="Last detection"
          value={loading ? '—' : lastDetectionAt ? timeAgo(lastDetectionAt) : 'none'}
          icon={<Clock size={20} />}
          accentColor="#f59e0b"
          subtitle={lastDetectionAt ? formatDateTime(lastDetectionAt) : 'no body caught yet'}
        />
        <StatCard
          label="Sensor"
          value={sensor ?? 'not reported'}
          icon={<Radio size={20} />}
          accentColor="#a78bfa"
          subtitle={device?.name ?? 'not registered yet'}
        />
        <StatCard
          label="Station heartbeat"
          value={
            heartbeatAge === null ? 'never' : `${Math.round(heartbeatAge / 1000)} s`
          }
          icon={connected ? <Wifi size={20} /> : <WifiOff size={20} />}
          accentColor={connected ? '#10b981' : '#ef4444'}
          subtitle={device?.ip_address ? `ip ${device.ip_address}` : 'waiting for the board'}
        />
      </div>

      {/* The detections themselves */}
      <div className="card p-5">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-sm font-semibold text-[#e6edf5]">Detections</h3>
          <span className="text-[10px] text-[#5a6a82] font-mono">
            security_events · source {RADAR_STATION_ID} · live + 2 s re-read
          </span>
        </div>

        {loading ? (
          <LoadingState message="Reading the radar station..." />
        ) : detections.length === 0 ? (
          <EmptyState
            icon={<Radar size={24} />}
            title="No detections yet"
            description={
              connected
                ? 'The radar is connected and has not caught a body yet. Wave a hand in front of it: the row appears here the moment the station reports it, without a reload.'
                : 'Nothing has arrived from the radar station. Check that the board is powered, joined to the 2.4 GHz Wi-Fi, and carrying the right device token — until it sends a heartbeat this page will not pretend the area is clear.'
            }
          />
        ) : (
          <div className="flex flex-col gap-2 max-h-[520px] overflow-y-auto">
            {detections.map((ev) => {
              const kind = eventKind(ev);
              const age = now - new Date(ev.detected_at).getTime();
              const fresh = age >= 0 && age < 6_000;
              return (
                <div
                  key={ev.id}
                  className={`flex items-start gap-3 p-3 rounded-lg border transition-colors ${
                    fresh
                      ? 'bg-warning/5 border-warning/40'
                      : 'bg-base/40 border-border-subtle'
                  }`}
                >
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 mb-1 flex-wrap">
                      <SeverityBadge severity={ev.severity} />
                      <span className="text-[10px] font-mono text-[#5a6a82] border border-border-subtle rounded px-1.5 py-0.5">
                        {RADAR_STATION_ID}
                      </span>
                      {kind && (
                        <span className="text-[10px] font-mono text-primary">{kind}</span>
                      )}
                      {fresh && (
                        <span className="badge bg-warning/15 text-warning border border-warning/30">
                          new
                        </span>
                      )}
                    </div>
                    <p className="text-sm text-[#e6edf5]">
                      {ev.description || 'Presence reported by the radar'}
                    </p>
                  </div>
                  <div className="text-right whitespace-nowrap">
                    <p className="text-[10px] font-mono text-[#8b9bb4]">
                      {formatDateTime(ev.detected_at)}
                    </p>
                    <p className="text-[10px] text-[#5a6a82]">{timeAgo(ev.detected_at)}</p>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      <p className="text-[11px] text-[#5a6a82] max-w-3xl">
        The radar reports through the same device route as the other stations, so every
        detection is a <span className="font-mono text-[#8b9bb4]">security_events</span> row
        and reaches the alert chain unchanged. "Presence" is a report inside the hold window;
        "clear" needs a live heartbeat as well as silence, because a dead sensor and a quiet
        room look the same from here.
      </p>
    </div>
  );
}
