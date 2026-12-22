import { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Bell,
  Boxes,
  CircleHelp,
  Link2,
  RefreshCw,
  Wifi,
  WifiOff,
} from 'lucide-react';
import {
  CannonCarGlyph,
  DisplayBoardGlyph,
  FireCarGlyph,
  HelicopterGlyph,
  RadarGlyph,
  VaultGlyph,
} from '@/components/HardwareGlyphs';
import { SectionHeader } from '@/components/SectionHeader';
import { SeverityBadge } from '@/components/Badges';
import { LoadingState } from '@/components/States';
import { useAuth } from '@/context/AuthContext';
import { timeAgo } from '@/lib/format';
import { HEARTBEAT_FRESH_MS, heartbeatAgeMs } from '@/lib/stations';
import type { PageId } from '@/components/AppShell';
import type { HardwareDevice } from '@/types';
import {
  eventKind,
  eventStation,
  type StationEvent,
  type StationRole,
  type StationRoleName,
} from '@/hooks/useHardDashboard';
import {
  RADAR_STATION_ID,
  useRadarSweep,
  useDetectionTrail,
  type RadarSweep,
} from '@/hooks/useRadar';
import { SweepDial } from '@/components/SweepDial';
import { useSerialStation, type SerialStation } from '@/hooks/useSerialStation';
import { SerialConnect } from '@/components/SerialConnect';
import {
  isRadarHold,
  radarPresence,
  useHardwareThertix,
  type RadarPresence,
  type ThingState,
} from '@/hooks/useHardwareThertix';

/**
 * Hardware Thertix.
 *
 * The physical side of the platform on one screen: the three stations, each on
 * its own panel (display board, vault with its sensors, radar), and the objects
 * that move (the helicopter and the two cars).
 *
 * Two rules decide everything on this page:
 *   - connected means a heartbeat inside the window, so a board that went quiet
 *     reads as not connected and never as fine;
 *   - a radar that is not reporting does not get to say the area is clear.
 */

interface StationDef {
  role: StationRoleName;
  name: string;
  ar: string;
  icon: React.ReactNode;
  accent: string;
  what: string;
  parts: string[];
  link: string;
  /** The station identifier this thing's board should report as, shown while
   *  nothing is bound so the sketch and the console agree on a name. */
  suggestedId?: string;
}

const STATIONS: StationDef[] = [
  {
    role: 'display',
    name: 'Display Board',
    ar: 'لوحة العرض',
    icon: <DisplayBoardGlyph size={40} />,
    accent: '#00d4ff',
    what: 'The board in the room: what the platform decided, shown where people can see it.',
    parts: [
      'LCD 16x2',
      'Two OLEDs (events per minute, threat gauge)',
      'Green, yellow and red LEDs',
      'Buzzer',
      'NORMAL, OFF and EMERGENCY buttons',
    ],
    link: 'USB serial to the laptop bridge. The board has no Wi-Fi of its own.',
  },
  {
    role: 'vault',
    name: 'Vault',
    ar: 'الخزنة',
    icon: <VaultGlyph size={40} />,
    accent: '#f59e0b',
    what: 'The safe with its own sensors: correct code, wrong code, and a body next to it.',
    parts: ['Keypad', 'PIR motion sensor', 'Red and green LEDs', 'LCD 16x2'],
    link: 'Wi-Fi, on its own device token.',
  },
  {
    role: 'radar',
    name: 'Radar',
    ar: 'الرادار',
    icon: <RadarGlyph size={40} />,
    accent: '#a78bfa',
    what: 'The presence sensor on the safe: it reports a body the moment it catches one.',
    parts: ['Presence sensor (module not named yet)', 'ESP32 board on the safe'],
    link: 'Wi-Fi, on its own device token.',
  },
];

/**
 * The objects that move. They are not presence sensors and they are kept out of
 * the station row, but each one is still a station in the platform's sense: an
 * identifier, a heartbeat every 20 s and its own rows in the event log.
 */
const OBJECTS: StationDef[] = [
  {
    role: 'helicopter',
    name: 'Helicopter',
    ar: 'الهليكوبتر',
    icon: <HelicopterGlyph size={40} />,
    accent: '#14b8a6',
    what: 'An object the platform would drive, not a sensor: the toy helicopter is steered by IR, so it needs a transmitter bridge before it can report anything.',
    parts: ['IR toy helicopter', 'ESP32 + IR LED bridge (not built)', 'TSOP38238 to learn the remote'],
    link: 'IR bridge, on its own device token, once the bridge exists.',
    suggestedId: 'helicopter-ir',
  },
  {
    role: 'car_1',
    name: 'Fire car',
    ar: 'عربية المطافي',
    icon: <FireCarGlyph size={40} />,
    accent: '#f97316',
    what: 'The robot car he built on the red two-deck chassis, carrying the water cannon. It reports as its own station like everything else here.',
    parts: ['Two-deck chassis', 'Four yellow wheels', 'Water cannon', 'ESP32 on the lower deck'],
    link: 'Wi-Fi, on its own device token.',
    suggestedId: 'car-fire',
  },
  {
    role: 'car_2',
    name: 'Cannon car',
    ar: 'عربية المدفع',
    icon: <CannonCarGlyph size={40} />,
    accent: '#60a5fa',
    what: 'The second robot car: the same chassis, carrying the servo turret and its long barrel over a breadboard on the upper deck.',
    parts: ['Same chassis as the fire car', 'Servo turret', 'Long barrel', 'Breadboard on the upper deck'],
    link: 'Wi-Fi, on its own device token.',
    suggestedId: 'car-cannon',
  },
];

function humanAge(ms: number | null): string {
  if (ms === null) return 'never';
  if (ms < 2000) return 'just now';
  if (ms < 60_000) return `${Math.floor(ms / 1000)}s ago`;
  if (ms < 3_600_000) return `${Math.floor(ms / 60_000)}m ago`;
  if (ms < 86_400_000) return `${Math.floor(ms / 3_600_000)}h ago`;
  return `${Math.floor(ms / 86_400_000)}d ago`;
}

function StateChip({ state }: { state: ThingState }) {
  if (state === 'connected') {
    return (
      <span className="badge bg-success/15 text-success border border-success/30">
        <span className="w-1.5 h-1.5 rounded-full bg-success glow-dot animate-pulse-slow" />
        connected
      </span>
    );
  }
  if (state === 'down') {
    return (
      <span className="badge bg-error/15 text-error border border-error/30">
        <span className="w-1.5 h-1.5 rounded-full bg-error" />
        not connected
      </span>
    );
  }
  if (state === 'unconfigured') {
    return (
      <span className="badge bg-warning/10 text-warning border border-warning/30">
        <CircleHelp size={11} />
        not configured
      </span>
    );
  }
  return (
    <span className="badge bg-white/5 text-[#8b9bb4] border border-white/10">
      <span className="w-1.5 h-1.5 rounded-full bg-[#5a6a82]" />
      no station bound
    </span>
  );
}

function DeliveryChip({ status }: { status: string | null }) {
  if (!status) return <span className="text-[10px] font-mono text-[#5a6a82]">telegram · no record</span>;
  const map: Record<string, string> = {
    sent: 'bg-success/15 text-success border border-success/30',
    queued: 'bg-warning/15 text-warning border border-warning/30',
    failed: 'bg-error/15 text-error border border-error/30',
    skipped: 'bg-white/5 text-[#8b9bb4] border border-white/10',
  };
  return (
    <span className={`badge ${map[status] ?? 'bg-white/5 text-[#8b9bb4] border border-white/10'}`}>
      telegram · {status}
    </span>
  );
}

function PresenceBlock({
  state,
  bound,
  presence,
  now,
}: {
  state: ThingState;
  bound: boolean;
  presence: RadarPresence;
  now: number;
}) {
  const connected = state === 'connected';
  const label = !bound
    ? 'RADAR NOT SET UP'
    : !connected
      ? 'RADAR NOT CONNECTED'
      : presence.detected
        ? 'PRESENCE DETECTED'
        : 'AREA CLEAR';
  const tone = !bound ? '#8b9bb4' : !connected ? '#ef4444' : presence.detected ? '#dc2626' : '#10b981';
  const surface = !bound
    ? 'border-border-subtle bg-base/40'
    : !connected
      ? 'border-error/30 bg-error/5'
      : presence.detected
        ? 'border-critical/50 bg-critical/10'
        : 'border-success/25 bg-success/5';

  const lastAge = presence.lastDetectionAt
    ? now - new Date(presence.lastDetectionAt).getTime()
    : null;

  return (
    <div className={`rounded-lg border px-3 py-3 ${surface}`}>
      <div className="flex items-center gap-2">
        {connected && presence.detected ? (
          <span className="w-2.5 h-2.5 rounded-full bg-critical glow-dot animate-pulse" />
        ) : (
          <span
            className="w-2.5 h-2.5 rounded-full"
            style={{ backgroundColor: tone, opacity: connected ? 0.9 : 1 }}
          />
        )}
        <span className="text-sm font-bold tracking-wide" style={{ color: tone }}>
          {label}
        </span>
        {presence.holdActive && connected && (
          <span className="text-[10px] font-mono text-[#c98a8a] border border-critical/30 rounded px-1.5 py-0.5">
            body holding
          </span>
        )}
      </div>
      <p className="text-[11px] text-[#8b9bb4] mt-1.5 leading-relaxed">
        {!bound
          ? 'No radar station is bound to this role yet, so there is no presence to report. Bind the board that watches the safe and its state shows here.'
          : !connected
            ? 'Nothing is reporting from the radar, so the area is unknown. It is not shown as clear.'
            : presence.detected
              ? `A report landed ${lastAge === null ? 'just now' : humanAge(Math.max(0, lastAge))}. The area reads as occupied while reports keep arriving.`
              : 'The radar is reporting and nothing is in front of it.'}
      </p>
      <div className="flex items-center justify-between mt-2 text-[10px] font-mono text-[#5a6a82]">
        <span>
          last detection{' '}
          {presence.lastDetectionAt ? humanAge(Math.max(0, now - new Date(presence.lastDetectionAt).getTime())) : 'never'}
        </span>
        <span>{presence.detections24h} in 24h</span>
      </div>
    </div>
  );
}

interface StationPanelProps {
  def: StationDef;
  bound: StationRole | undefined;
  device: HardwareDevice | undefined;
  state: ThingState;
  events: StationEvent[];
  presence: RadarPresence;
  sweep?: RadarSweep;
  trail?: ReturnType<typeof useDetectionTrail>;
  serial?: SerialStation;
  serialStation?: string;
  deliveryByEvent: Map<string, string>;
  canEdit: boolean;
  busy: boolean;
  now: number;
  bindable: { identifier: string; deviceName: string | null }[];
  onBind: (role: StationRoleName, identifier: string) => void;
}

function StationPanel({
  def,
  bound,
  device,
  state,
  events,
  presence,
  sweep,
  trail,
  serial,
  serialStation,
  deliveryByEvent,
  canEdit,
  busy,
  now,
  bindable,
  onBind,
}: StationPanelProps) {
  const detections = events.filter((ev) => !isRadarHold(ev));
  const lastEvent = detections[0];
  const last24h = detections.filter(
    (ev) => now - new Date(ev.detected_at).getTime() < 24 * 60 * 60 * 1000
  ).length;
  const age = heartbeatAgeMs(device, now);

  // The disc only claims what the newest reading says, plus the marks behind it.
  const dialHasReading = Boolean(sweep) && sweep!.angle !== null && !sweep!.empty && !sweep!.error;
  const dialFresh = dialHasReading && Boolean(sweep?.live);
  const dialInRange = dialFresh && Boolean(sweep?.hit);
  const dialTone = !dialHasReading ? '#5a6a82' : !dialFresh ? '#f59e0b' : dialInRange ? '#dc2626' : '#10b981';

  return (
    <div
      className="card p-5 flex flex-col gap-3 relative overflow-hidden"
      style={{ borderColor: state === 'connected' ? '#10b98155' : undefined }}
    >
      <div
        className="absolute inset-x-0 top-0 h-0.5"
        style={{ backgroundColor: def.accent, opacity: state === 'unbound' ? 0.25 : 0.8 }}
      />
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-center gap-2">
          <span
            className="w-12 h-12 rounded-lg flex items-center justify-center shrink-0"
            style={{ backgroundColor: `${def.accent}1a`, color: def.accent }}
          >
            {def.icon}
          </span>
          <div>
            <p className="text-sm font-semibold text-[#e6edf5]">{def.name}</p>
            <p className="text-[11px] text-[#8b9bb4]" dir="rtl">{def.ar}</p>
          </div>
        </div>
        <StateChip state={state} />
      </div>

      <p className="text-[11px] text-[#5a6a82] leading-relaxed">{def.what}</p>

      {def.role === 'radar' && (
        <PresenceBlock state={state} bound={Boolean(bound)} presence={presence} now={now} />
      )}

      {def.role === 'radar' && sweep && (
        <div className="rounded-lg border border-border-subtle bg-base/40 px-3 py-2">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[10px] uppercase tracking-wider text-[#5a6a82]">live sweep</span>
            <span
              className="text-[10px] font-mono"
              style={{ color: sweep.live ? '#10b981' : '#f59e0b' }}
            >
              {sweep.error
                ? 'not wired'
                : sweep.empty
                  ? 'no reading yet'
                  : sweep.live
                    ? 'reading now'
                    : 'stale'}
            </span>
          </div>
          <p className="text-xs font-mono text-[#e6edf5] mt-1">
            {sweep.angle === null ? '—' : `${sweep.angle}°`}
            <span className="text-[#5a6a82]"> · </span>
            {sweep.distanceCm === null || sweep.distanceCm >= 900 ? 'no return' : `${sweep.distanceCm} cm`}
            {sweep.rangeCm !== null && (
              <span className="text-[#5a6a82]"> · range {sweep.rangeCm} cm</span>
            )}
          </p>
          <p className="text-[10px] text-[#5a6a82] mt-0.5">
            {sweep.error
              ? 'the sweep table is missing; run 20261222070000_radar_live_sweep.sql'
              : sweep.empty
                ? 'no reading has arrived: connect the cable or start the bridge'
                : sweep.live
                  ? sweep.hit
                    ? 'something inside range'
                    : 'nothing inside range'
                  : 'the beam is where the servo stopped; connect the cable or check the bridge'}
          </p>
          {trail && (
            <div className="flex justify-center mt-2">
              <SweepDial
                angle={sweep.angle}
                distanceCm={sweep.distanceCm}
                rangeCm={sweep.rangeCm}
                inRange={dialInRange}
                fresh={dialFresh}
                hasReading={dialHasReading}
                tone={dialTone}
                points={trail.points}
                now={trail.now}
                width={250}
              />
            </div>
          )}
        </div>
      )}

      {def.role === 'radar' && serial && (
        <SerialConnect serial={serial} station={serialStation ?? RADAR_STATION_ID} compact />
      )}

      <div className="rounded-lg bg-base/50 border border-border-subtle p-3 space-y-1.5">
        {!bound ? (
          <div className="space-y-1">
            <p className="text-xs text-[#8b9bb4]">
              No station identifier is bound to this role yet, so there is nothing to report.
            </p>
            {def.suggestedId && (
              <p className="text-[10px] font-mono text-[#5a6a82]">
                its board should report as <span className="text-[#8b9bb4]">{def.suggestedId}</span>
              </p>
            )}
          </div>
        ) : (
          <>
            <div className="flex items-center justify-between">
              <span className="text-[10px] uppercase tracking-wider text-[#5a6a82]">station</span>
              <span className="text-xs font-mono text-[#e6edf5]">{bound.station_identifier}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-[10px] uppercase tracking-wider text-[#5a6a82]">heartbeat</span>
              <span className={`text-xs font-mono ${state === 'connected' ? 'text-success' : 'text-error'}`}>
                {age === null ? 'none received' : humanAge(age)}
              </span>
            </div>
            <div className="flex items-center justify-between gap-3">
              <span className="text-[10px] uppercase tracking-wider text-[#5a6a82] whitespace-nowrap">device</span>
              <span
                className="text-xs font-mono text-[#8b9bb4] truncate"
                title={device ? `${device.name} · ${device.firmware_version ?? 'no firmware reported'}` : 'not registered'}
              >
                {device ? `${device.name} · ${device.firmware_version ?? 'no fw'}` : 'not registered'}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-[10px] uppercase tracking-wider text-[#5a6a82]">reports / 24h</span>
              <span className="text-xs font-mono text-[#e6edf5]">{last24h}</span>
            </div>
            <div className="flex items-center justify-between gap-3">
              <span className="text-[10px] uppercase tracking-wider text-[#5a6a82] whitespace-nowrap">path</span>
              <span className="text-[10px] text-[#8b9bb4] text-right leading-tight">{def.link}</span>
            </div>
          </>
        )}
      </div>

      <div>
        <p className="text-[10px] uppercase tracking-wider text-[#5a6a82] mb-1.5">on the board</p>
        <div className="flex flex-wrap gap-1.5">
          {def.parts.map((part) => (
            <span
              key={part}
              className="text-[10px] text-[#8b9bb4] border border-border-subtle rounded px-1.5 py-0.5"
            >
              {part}
            </span>
          ))}
        </div>
      </div>

      {lastEvent ? (
        <div className="rounded-lg bg-base/40 border border-border-subtle p-3">
          <div className="flex items-center gap-2 mb-1 flex-wrap">
            <SeverityBadge severity={lastEvent.severity} />
            {eventKind(lastEvent) && (
              <span className="text-[10px] font-mono text-primary">{eventKind(lastEvent)}</span>
            )}
            <span className="text-[10px] text-[#5a6a82] ml-auto">
              {timeAgo(lastEvent.detected_at)}
            </span>
          </div>
          <p className="text-xs text-[#e6edf5] line-clamp-2">
            {lastEvent.description || lastEvent.attack_category}
          </p>
          <div className="mt-2">
            <DeliveryChip status={deliveryByEvent.get(lastEvent.id) ?? null} />
          </div>
        </div>
      ) : (
        <p className="text-[11px] text-[#5a6a82] italic">
          {state === 'connected'
            ? 'Connected, and nothing reported since the page opened the log.'
            : 'No event recorded from this station yet.'}
        </p>
      )}

      {canEdit && (
        <div className="mt-auto pt-1">
          <label className="text-[10px] uppercase tracking-wider text-[#5a6a82] flex items-center gap-1 mb-1">
            <Link2 size={11} /> bind station
          </label>
          <select
            className="input-field text-xs"
            value={bound?.station_identifier ?? ''}
            disabled={busy}
            onChange={(e) => onBind(def.role, e.target.value)}
          >
            <option value="">— not bound —</option>
            {bindable.map((s) => (
              <option key={s.identifier} value={s.identifier}>
                {s.identifier}
                {s.deviceName ? ` · ${s.deviceName}` : ' · events only, no heartbeat yet'}
              </option>
            ))}
          </select>
        </div>
      )}
    </div>
  );
}

export function HardwareThertixPage({ onNavigate }: { onNavigate?: (page: PageId) => void }) {
  const { profile } = useAuth();
  const canEdit = profile?.role === 'admin' || profile?.role === 'analyst';

  const {
    devices,
    roles,
    events,
    deliveries,
    loading,
    error,
    now,
    stationOf,
    deviceOf,
    eventsFor,
    stateOf,
    refetch,
    bind,
  } = useHardwareThertix(60);

  const [bindError, setBindError] = useState<string | null>(null);
  const [busyRole, setBusyRole] = useState<StationRoleName | null>(null);

  const deliveryByEvent = useMemo(() => {
    const map = new Map<string, string>();
    for (const d of deliveries) {
      if (d.event_id && !map.has(d.event_id)) map.set(d.event_id, d.effective_status);
    }
    return map;
  }, [deliveries]);

  const bindable = useMemo(() => {
    const map = new Map<string, string | null>();
    for (const d of devices) map.set(d.station_identifier, d.name);
    for (const ev of events) {
      const id = eventStation(ev);
      if (!map.has(id)) map.set(id, null);
    }
    return [...map.entries()]
      .map(([identifier, deviceName]) => ({ identifier, deviceName }))
      .sort((a, b) => a.identifier.localeCompare(b.identifier));
  }, [devices, events]);

  const radarBound = stationOf('radar');
  const presence = radarPresence(events, radarBound?.station_identifier, now);
  const radarSweep = useRadarSweep(radarBound?.station_identifier ?? RADAR_STATION_ID);
  // The cable path: the page reads the board's USB serial itself, no bridge.
  const radarSerialStation = radarBound?.station_identifier ?? RADAR_STATION_ID;
  // Marks on the disc: what the readings found, fading with age.
  const radarTrail = useDetectionTrail(radarSweep);
  const radarSerial = useSerialStation(radarSerialStation, {
    onDetection: (reading) => radarTrail.add(reading.angle, reading.distanceCm),
  });

  const stationStates = STATIONS.map((s) => stateOf(s.role));
  const objectStates = OBJECTS.map((o) => stateOf(o.role));
  const allStates: ThingState[] = [...stationStates, ...objectStates];

  const reporting = allStates.filter((s) => s === 'connected').length;
  const down = allStates.filter((s) => s === 'down').length;
  const unbound = allStates.filter((s) => s === 'unbound').length;
  const configuredCount = allStates.length;

  const feed = events.filter((ev) => !isRadarHold(ev)).slice(0, 20);

  async function handleBind(role: StationRoleName, identifier: string) {
    setBindError(null);
    setBusyRole(role);
    const err = await bind(role, identifier || null, profile?.id ?? null);
    if (err) setBindError(err);
    setBusyRole(null);
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Hardware Thertix"
        description="The physical side on one screen: three stations, each on its own, and the objects that move"
        icon={<Boxes size={20} />}
        actions={
          <div className="flex items-center gap-2">
            {onNavigate && (
              <button onClick={() => onNavigate('hard')} className="btn-ghost">
                <Activity size={14} />
                Alert chain
              </button>
            )}
            <button onClick={refetch} className="btn-ghost">
              <RefreshCw size={14} />
              Refresh
            </button>
          </div>
        }
      />

      {error && (
        <div className="rounded-lg border border-error/30 bg-error/10 px-4 py-2 text-xs text-error">
          {error}
        </div>
      )}

      {bindError && (
        <div className="rounded-lg border border-error/30 bg-error/10 px-4 py-2 text-xs text-error">
          {bindError}
        </div>
      )}

      {/* The whole physical side in one line, before any panel. */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="card p-4">
          <div className="flex items-center gap-2 mb-1">
            {reporting > 0 ? <Wifi size={14} className="text-success" /> : <WifiOff size={14} className="text-error" />}
            <span className="text-[10px] uppercase tracking-wider text-[#5a6a82]">reporting</span>
          </div>
          <p className="text-2xl font-bold text-[#e6edf5]">
            {reporting}
            <span className="text-sm text-[#5a6a82] font-normal"> / {configuredCount}</span>
          </p>
          <p className="text-[10px] text-[#5a6a82] mt-1">
            heartbeat inside {Math.round(HEARTBEAT_FRESH_MS / 1000)}s
          </p>
        </div>
        <div className="card p-4">
          <div className="flex items-center gap-2 mb-1">
            <WifiOff size={14} className="text-error" />
            <span className="text-[10px] uppercase tracking-wider text-[#5a6a82]">not connected</span>
          </div>
          <p className="text-2xl font-bold" style={{ color: down > 0 ? '#ef4444' : '#e6edf5' }}>{down}</p>
          <p className="text-[10px] text-[#5a6a82] mt-1">bound, and quiet</p>
        </div>
        <div className="card p-4">
          <div className="flex items-center gap-2 mb-1">
            <Link2 size={14} className="text-[#5a6a82]" />
            <span className="text-[10px] uppercase tracking-wider text-[#5a6a82]">no station bound</span>
          </div>
          <p className="text-2xl font-bold text-[#e6edf5]">{unbound}</p>
          <p className="text-[10px] text-[#5a6a82] mt-1">nothing assigned yet</p>
        </div>
        <div className="card p-4">
          <div className="flex items-center gap-2 mb-1">
            <CircleHelp size={14} className="text-primary" />
            <span className="text-[10px] uppercase tracking-wider text-[#5a6a82]">objects</span>
          </div>
          <p className="text-2xl font-bold text-[#e6edf5]">
            {objectStates.filter((s) => s === 'connected').length}
            <span className="text-sm text-[#5a6a82] font-normal"> / {OBJECTS.length}</span>
          </p>
          <p className="text-[10px] text-[#5a6a82] mt-1">two cars and the helicopter</p>
        </div>
      </div>

      {(down > 0 || unbound > 0) && (
        <div className="rounded-lg border border-warning/30 bg-warning/5 px-4 py-2.5 flex items-start gap-3">
          <AlertTriangle size={15} className="text-warning mt-0.5 shrink-0" />
          <p className="text-[11px] text-[#c9b48a] leading-relaxed">
            {down + unbound} of the {configuredCount} configured things{' '}
            {down + unbound === 1 ? 'is' : 'are'} not reporting
            {down > 0 && unbound > 0
              ? ` (${down} bound and quiet, ${unbound} with no station bound yet)`
              : down > 0
                ? ' (bound and quiet)'
                : ' (no station bound yet)'}
            . Nothing on this page is assumed to work: a thing with no fresh heartbeat reads as not
            connected, and the radar does not claim the area is clear while it is quiet.
          </p>
        </div>
      )}

      {loading ? (
        <LoadingState message="Reading the physical side..." />
      ) : (
        <>
          <div>
            <div className="flex items-center justify-between mb-3">
              <div>
                <h2 className="text-sm font-semibold text-[#e6edf5]">The three stations</h2>
                <p className="text-[11px] text-[#5a6a82]">
                  One panel each. A station is its own thing, so none of them are merged into one board.
                </p>
              </div>
              <span className="text-[10px] font-mono text-[#5a6a82]">
                {stationStates.filter((s) => s === 'connected').length} of {STATIONS.length} connected
              </span>
            </div>
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              {STATIONS.map((def) => {
                const bound = stationOf(def.role);
                return (
                  <StationPanel
                    key={def.role}
                    def={def}
                    bound={bound}
                    device={deviceOf(bound?.station_identifier)}
                    state={stateOf(def.role)}
                    events={eventsFor(bound?.station_identifier)}
                    presence={presence}
                    sweep={def.role === 'radar' ? radarSweep : undefined}
                    trail={def.role === 'radar' ? radarTrail : undefined}
                    serial={def.role === 'radar' ? radarSerial : undefined}
                    serialStation={radarSerialStation}
                    deliveryByEvent={deliveryByEvent}
                    canEdit={canEdit}
                    busy={busyRole === def.role}
                    now={now}
                    bindable={bindable}
                    onBind={handleBind}
                  />
                );
              })}
            </div>
          </div>

          <div>
            <div className="flex items-center justify-between mb-3">
              <div>
                <h2 className="text-sm font-semibold text-[#e6edf5]">The objects that move</h2>
                <p className="text-[11px] text-[#5a6a82]">
                  Two robot cars and the helicopter, kept out of the stations: they are not presence sensors,
                  but each one is a station in the platform's sense — an identifier, a heartbeat, its own events.
                </p>
              </div>
              <span className="text-[10px] font-mono text-[#5a6a82]">own slot, not a station</span>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              {OBJECTS.map((def) => {
                const bound = stationOf(def.role);
                return (
                  <StationPanel
                    key={def.role}
                    def={def}
                    bound={bound}
                    device={deviceOf(bound?.station_identifier)}
                    state={stateOf(def.role)}
                    events={eventsFor(bound?.station_identifier)}
                    presence={presence}
                    sweep={def.role === 'radar' ? radarSweep : undefined}
                    trail={def.role === 'radar' ? radarTrail : undefined}
                    serial={def.role === 'radar' ? radarSerial : undefined}
                    serialStation={radarSerialStation}
                    deliveryByEvent={deliveryByEvent}
                    canEdit={canEdit}
                    busy={busyRole === def.role}
                    now={now}
                    bindable={bindable}
                    onBind={handleBind}
                  />
                );
              })}
            </div>
          </div>

          <div className="card p-5">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-sm font-semibold text-[#e6edf5]">Latest from the physical side</h3>
              <span className="text-[10px] text-[#5a6a82] font-mono">
                security_events · source station*
              </span>
            </div>
            {feed.length === 0 ? (
              <div className="flex items-start gap-3 rounded-lg bg-base/40 border border-border-subtle p-4">
                <Bell size={18} className="text-[#5a6a82] mt-0.5" />
                <p className="text-xs text-[#8b9bb4]">
                  Nothing has been reported yet. The moment a station sends an event it lands here, on its
                  panel above, and in the alert chain.
                </p>
              </div>
            ) : (
              <div className="flex flex-col gap-2 max-h-[420px] overflow-y-auto">
                {feed.map((ev) => {
                  const station = eventStation(ev);
                  const boundRole = roles.find((r) => r.station_identifier === station);
                  return (
                    <div
                      key={ev.id}
                      className="flex items-start gap-3 p-3 rounded-lg bg-base/40 border border-border-subtle"
                    >
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-2 mb-1 flex-wrap">
                          <SeverityBadge severity={ev.severity} />
                          <span className="text-[10px] font-mono text-[#5a6a82] border border-border-subtle rounded px-1.5 py-0.5">
                            {station}
                          </span>
                          {boundRole && (
                            <span className="text-[10px] font-mono text-primary">{boundRole.role}</span>
                          )}
                          {eventKind(ev) && (
                            <span className="text-[10px] font-mono text-primary">{eventKind(ev)}</span>
                          )}
                        </div>
                        <p className="text-sm text-[#e6edf5]">
                          {ev.description || ev.attack_category}
                        </p>
                      </div>
                      <div className="flex flex-col items-end gap-1">
                        <span className="text-[10px] text-[#5a6a82] font-mono whitespace-nowrap">
                          {timeAgo(ev.detected_at)}
                        </span>
                        <DeliveryChip status={deliveryByEvent.get(ev.id) ?? null} />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </>
      )}

      <div className="rounded-lg border border-border-subtle bg-base/30 px-4 py-3 flex items-start gap-3">
        <AlertTriangle size={15} className="text-[#5a6a82] mt-0.5 shrink-0" />
        <p className="text-[11px] text-[#5a6a82] leading-relaxed">
          How this page decides what to show: connection comes from the heartbeat age (under{' '}
          {Math.round(HEARTBEAT_FRESH_MS / 1000)} seconds), not from a stored status column, so a board that
          went quiet is reported as not connected. Every row is a real row in the platform database. The two
          robot cars and the helicopter are objects, not presence sensors, and each one reports as its own
          station once its board is bound and checking in; until then the panel says so instead of guessing.
        </p>
      </div>
    </div>
  );
}
