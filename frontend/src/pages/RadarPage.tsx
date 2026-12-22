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
  useRadarSweep,
  eventKind,
  eventSensor,
  RADAR_STATION_ID,
  PRESENCE_HOLD_MS,
  RADAR_SWEEP_LIVE_MS,
} from '@/hooks/useRadar';
import { useSerialStation } from '@/hooks/useSerialStation';
import { SerialConnect } from '@/components/SerialConnect';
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

/**
 * The sweep.
 *
 * A drawing of the half circle the servo actually covers, with the beam where the
 * servo is and a dot where the sonar found something. Everything on it comes from
 * the newest reading in `radar_live`; when that reading goes stale the beam stops
 * and the panel says so, because a frozen beam and a stopped servo look the same.
 */
function SweepPanel({
  sweep,
  presenceState,
}: {
  sweep: ReturnType<typeof useRadarSweep>;
  presenceState: 'presence' | 'clear' | 'offline';
}) {
  const notWired = Boolean(sweep.error);
  const hasReading = sweep.angle !== null && !sweep.empty && !notWired;
  const fresh = hasReading && sweep.live;
  const inRange = fresh && sweep.hit;
  const tone = !hasReading ? '#5a6a82' : !fresh ? '#f59e0b' : inRange ? '#dc2626' : '#10b981';

  const maxRange = Math.max(sweep.rangeCm ?? 40, 100);
  const angle = sweep.angle ?? 90;
  const radians = (angle * Math.PI) / 180;
  const cx = 180;
  const cy = 168;
  const r = 148;
  const beamX = cx - r * Math.cos(radians);
  const beamY = cy - r * Math.sin(radians);

  const distance = sweep.distanceCm;
  const dotRadius =
    fresh && distance !== null && distance < 900
      ? Math.max(6, Math.min(r, (distance / maxRange) * r))
      : null;
  const dotX = dotRadius === null ? 0 : cx - dotRadius * Math.cos(radians);
  const dotY = dotRadius === null ? 0 : cy - dotRadius * Math.sin(radians);

  const headline = notWired
    ? 'SWEEP NOT WIRED'
    : !hasReading
    ? 'NO SWEEP YET'
    : !fresh
      ? 'SWEEP STALLED'
      : inRange
        ? 'IN RANGE'
        : 'NOTHING IN RANGE';

  const detail = notWired
    ? `The platform cannot read the sweep yet: ${sweep.error}. The migration 20261222070000_radar_live_sweep.sql has to run before the bridge has anywhere to write.`
    : !hasReading
    ? 'No reading has arrived from the sweeping radar. The board prints one line per reading over USB: press Connect station below to read it from this page, or run the bridge on the laptop.'
    : !fresh
      ? `The last reading was ${Math.round((sweep.ageMs ?? 0) / 1000)} s ago, so the beam is where the servo stopped. Either press Connect station below and read the board over the cable, or check the bridge on the laptop.`
      : inRange
        ? `Something is ${distance} cm away at ${angle}°, inside the ${sweep.rangeCm ?? 40} cm range.`
        : distance === null || distance >= 900
          ? `Nothing came back at ${angle}°, so the beam is reading open air.`
          : `The nearest thing at ${angle}° is ${distance} cm, outside the ${sweep.rangeCm ?? 40} cm range.`;

  return (
    <div className="card p-5" style={{ borderColor: `${tone}44` }}>
      <div className="grid grid-cols-1 lg:grid-cols-[1fr_auto] gap-6 items-center">
        <div className="min-w-0">
          <div className="flex items-center gap-2 mb-1">
            <Radar size={16} style={{ color: tone }} />
            <span className="text-[10px] font-semibold uppercase tracking-widest text-[#5a6a82]">
              Live sweep · servo 0–180°
            </span>
            <span
              className="text-[10px] font-mono px-1.5 py-0.5 rounded border"
              style={{ color: tone, borderColor: `${tone}55` }}
            >
              {fresh ? 'reading now' : hasReading ? 'stale' : 'no reading'}
            </span>
          </div>
          <h3 className="text-2xl font-bold tracking-tight" style={{ color: tone }}>
            {headline}
          </h3>
          <p className="text-sm text-[#8b9bb4] mt-1 max-w-xl">{detail}</p>

          <div className="flex flex-wrap items-end gap-6 mt-4">
            <div>
              <p className="text-[10px] uppercase tracking-wider text-[#5a6a82]">angle</p>
              <p className="text-3xl font-bold font-mono" style={{ color: tone }}>
                {sweep.angle === null ? '—' : `${sweep.angle}°`}
              </p>
            </div>
            <div>
              <p className="text-[10px] uppercase tracking-wider text-[#5a6a82]">distance</p>
              <p className="text-3xl font-bold font-mono" style={{ color: tone }}>
                {distance === null || distance >= 900 ? '—' : `${distance} cm`}
              </p>
            </div>
            <div>
              <p className="text-[10px] uppercase tracking-wider text-[#5a6a82]">range</p>
              <p className="text-lg font-mono text-[#8b9bb4]">{sweep.rangeCm ?? 40} cm</p>
            </div>
            <div>
              <p className="text-[10px] uppercase tracking-wider text-[#5a6a82]">
                presence · {Math.round(PRESENCE_HOLD_MS / 1000)} s
              </p>
              <p
                className="text-lg font-mono"
                style={{ color: presenceState === 'presence' ? '#dc2626' : '#8b9bb4' }}
              >
                {presenceState === 'presence'
                  ? 'detected'
                  : presenceState === 'clear'
                    ? 'clear'
                    : 'unknown'}
              </p>
            </div>
          </div>
        </div>

        <div className="justify-self-center lg:justify-self-end">
          <svg width={360} height={196} viewBox="0 0 360 196" role="img" aria-label="radar sweep">
            {/* the half circle the servo covers */}
            <path
              d={`M${cx - r} ${cy} A${r} ${r} 0 0 1 ${cx + r} ${cy}`}
              fill="none"
              stroke={`${tone}55`}
              strokeWidth="1.5"
            />
            {/* range rings at a third and two thirds of the range */}
            {[0.33, 0.66].map((f) => (
              <path
                key={f}
                d={`M${cx - r * f} ${cy} A${r * f} ${r * f} 0 0 1 ${cx + r * f} ${cy}`}
                fill="none"
                stroke="#1e2a3a"
                strokeWidth="1"
              />
            ))}
            {/* ticks every 30 degrees */}
            {[0, 30, 60, 90, 120, 150, 180].map((deg) => {
              const rad = (deg * Math.PI) / 180;
              return (
                <line
                  key={deg}
                  x1={cx - (r - 8) * Math.cos(rad)}
                  y1={cy - (r - 8) * Math.sin(rad)}
                  x2={cx - r * Math.cos(rad)}
                  y2={cy - r * Math.sin(rad)}
                  stroke="#283649"
                  strokeWidth="1"
                />
              );
            })}
            <line x1={cx - r} y1={cy} x2={cx + r} y2={cy} stroke="#283649" strokeWidth="1" />

            {/* the beam, at the angle the servo reported */}
            {hasReading && (
              <line
                x1={cx}
                y1={cy}
                x2={beamX}
                y2={beamY}
                stroke={tone}
                strokeWidth={inRange ? 3 : 2}
                opacity={fresh ? 0.95 : 0.35}
                strokeLinecap="round"
              />
            )}
            <circle cx={cx} cy={cy} r="4" fill={tone} opacity={fresh ? 1 : 0.4} />

            {/* what the sonar found on that beam */}
            {dotRadius !== null && (
              <>
                <circle cx={dotX} cy={dotY} r="7" fill={`${tone}33`} />
                <circle cx={dotX} cy={dotY} r="3.5" fill={tone} />
              </>
            )}

            {/* the numbers, under the arc */}
            <text x={cx - r} y={cy + 18} fill="#5a6a82" fontSize="10" fontFamily="monospace">
              0°
            </text>
            <text x={cx - 12} y={cy + 18} fill="#5a6a82" fontSize="10" fontFamily="monospace">
              90°
            </text>
            <text x={cx + r - 14} y={cy + 18} fill="#5a6a82" fontSize="10" fontFamily="monospace">
              180°
            </text>
          </svg>
        </div>
      </div>

      {hasReading && (
        <p className="text-[10px] text-[#5a6a82] mt-2 font-mono">
          last reading{' '}
          {sweep.ageMs === null ? 'never' : `${(sweep.ageMs / 1000).toFixed(1)} s ago`}
          {' · '}shown while it is under {RADAR_SWEEP_LIVE_MS / 1000} s old
          {sweep.firmware ? ` · fw ${sweep.firmware}` : ''}
        </p>
      )}
    </div>
  );
}

export function RadarPage() {
  const radar = useRadarStation(40);
  const sweep = useRadarSweep(RADAR_STATION_ID);
  // The cable, when it is plugged into this computer: same job the bridge did.
  const serial = useSerialStation(RADAR_STATION_ID);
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

      {/* The sweep: the servo's own angle and the distance it just measured. */}
      <SweepPanel sweep={sweep} presenceState={state} />

      {/* No bridge, no second program: the page reads the board over the cable. */}
      <SerialConnect serial={serial} station={RADAR_STATION_ID} />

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
