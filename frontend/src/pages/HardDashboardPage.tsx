import { useEffect, useMemo, useState } from 'react';
import {
  Monitor,
  DoorOpen,
  Lock,
  Radio,
  Send,
  Bell,
  Server,
  ArrowRight,
  RefreshCw,
  AlertTriangle,
  Link2,
  Wifi,
  WifiOff,
  Activity,
} from 'lucide-react';
import { SectionHeader } from '@/components/SectionHeader';
import { SeverityBadge } from '@/components/Badges';
import { LoadingState } from '@/components/States';
import { useHardwareDevices, useNotifications } from '@/hooks/useData';
import { usePlatformMode } from '@/hooks/usePlatformMode';
import { useAuth } from '@/context/AuthContext';
import { timeAgo } from '@/lib/format';
import {
  useStationRoles,
  useStationEventsLive,
  useAlertDeliveries,
  useTelegramStatus,
  bindStationRole,
  setTelegramChatId,
  heartbeatAgeMs,
  isStationConnected,
  eventStation,
  eventKind,
  HEARTBEAT_FRESH_MS,
  type StationRoleName,
  type StationEvent,
} from '@/hooks/useHardDashboard';

/**
 * Hard Dashboard.
 *
 * One page for the three physical stations of the platform (display, physical,
 * vault), their real connection state, the chain that carries an event from a
 * station to the console and to Telegram, and the record of what each alert
 * actually did.
 *
 * The rule this page is built around: a station with no fresh heartbeat is not
 * connected, and an alert that was never configured is not shown as delivered.
 */

interface StationDef {
  role: StationRoleName;
  name: string;
  ar: string;
  icon: React.ReactNode;
  accent: string;
  what: string;
}

const STATIONS: StationDef[] = [
  {
    role: 'display',
    name: 'Display Station',
    ar: 'محطة العرض',
    icon: <Monitor size={20} />,
    accent: '#00d4ff',
    what: 'The board on the table: LCD, keypad, and the verdict it shows.',
  },
  {
    role: 'physical',
    name: 'Physical Station',
    ar: 'محطة الفيزيكال',
    icon: <DoorOpen size={20} />,
    accent: '#a78bfa',
    what: 'Motion, door and tamper sensing around the demo room.',
  },
  {
    role: 'vault',
    name: 'Vault Station',
    ar: 'الخزنة',
    icon: <Lock size={20} />,
    accent: '#f59e0b',
    what: 'The safe: correct code, wrong code, forced opening.',
  },
];

const RECENT_ALERT_MS = 5 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;

function humanAge(ms: number | null): string {
  if (ms === null) return 'never';
  if (ms < 2000) return 'just now';
  if (ms < 60_000) return `${Math.floor(ms / 1000)}s ago`;
  if (ms < 3_600_000) return `${Math.floor(ms / 60_000)}m ago`;
  if (ms < 86_400_000) return `${Math.floor(ms / 3_600_000)}h ago`;
  return `${Math.floor(ms / 86_400_000)}d ago`;
}

function StateChip({ state }: { state: 'connected' | 'down' | 'unbound' }) {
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
  return (
    <span className="badge bg-white/5 text-[#8b9bb4] border border-white/10">
      <span className="w-1.5 h-1.5 rounded-full bg-[#5a6a82]" />
      no station bound
    </span>
  );
}

function DeliveryChip({ status }: { status: string | null }) {
  if (!status) {
    return <span className="text-[10px] font-mono text-[#5a6a82]">telegram · no record</span>;
  }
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

export function HardDashboardPage() {
  const { profile } = useAuth();
  const canEdit = profile?.role === 'admin' || profile?.role === 'analyst';

  const { data: devices, loading: devicesLoading, refetch: refetchDevices } = useHardwareDevices();
  const { data: roles, loading: rolesLoading, refetch: refetchRoles } = useStationRoles();
  const { data: events, loading: eventsLoading, refetch: refetchEvents } = useStationEventsLive(40);
  const { data: deliveries, refetch: refetchDeliveries } = useAlertDeliveries(30);
  const { status: telegram, refetch: refetchTelegram } = useTelegramStatus();
  const platform = usePlatformMode();
  const { data: notifications } = useNotifications(50);

  const [now, setNow] = useState(() => Date.now());
  const [bindError, setBindError] = useState<string | null>(null);
  const [busyRole, setBusyRole] = useState<StationRoleName | null>(null);
  const [chatDraft, setChatDraft] = useState('');
  const [chatSaved, setChatSaved] = useState(false);

  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    if (telegram?.chat_id) setChatDraft(telegram.chat_id);
  }, [telegram?.chat_id]);

  const deliveryByEvent = useMemo(() => {
    const map = new Map<string, string>();
    for (const d of deliveries) {
      if (d.event_id && !map.has(d.event_id)) map.set(d.event_id, d.effective_status);
    }
    return map;
  }, [deliveries]);

  const stationOf = (role: StationRoleName) => roles.find((r) => r.role === role);
  const deviceOf = (identifier: string | undefined) =>
    identifier ? devices.find((d) => d.station_identifier === identifier) : undefined;

  const eventsFor = (identifier: string | undefined) =>
    identifier
      ? events.filter((ev) => eventStation(ev) === identifier)
      : ([] as StationEvent[]);

  const connectedCount = STATIONS.filter((s) => {
    const bound = stationOf(s.role);
    return bound ? isStationConnected(deviceOf(bound.station_identifier), now) : false;
  }).length;
  const boundCount = STATIONS.filter((s) => Boolean(stationOf(s.role))).length;

  // Identifiers you can bind: a registered device, or a station that has already
  // reported an event but has no device row yet (it appears on its first heartbeat).
  const bindableStations = useMemo(() => {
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

  const newest = events[0];
  const newestAge = newest ? now - new Date(newest.detected_at).getTime() : null;
  const liveAlert = newest && newestAge !== null && newestAge < RECENT_ALERT_MS ? newest : null;

  const eventsLastHour = events.filter(
    (ev) => now - new Date(ev.detected_at).getTime() < 3_600_000
  ).length;
  const siteAlertsLastHour = notifications.filter(
    (n) => now - new Date(n.created_at).getTime() < 3_600_000
  ).length;

  // Why Telegram is not armed, in plain words. Shown as a strip on the page so a
  // quiet phone is never mistaken for a quiet platform.
  const telegramOffReason: string | null = !telegram
    ? 'the alert settings could not be read'
    : !telegram.enabled
      ? 'Telegram alerts are switched off for this platform'
      : !telegram.token_saved
        ? 'no bot token is saved'
        : !telegram.chat_id_set
          ? 'no chat id is set'
          : null;

  const telegramState = !telegram
    ? { label: 'unknown', tone: '#5a6a82' }
    : !telegram.token_saved
      ? { label: 'no bot token', tone: '#ef4444' }
      : !telegram.chat_id_set
        ? { label: 'no chat id', tone: '#f59e0b' }
        : telegram.last_delivery?.status === 'sent'
          ? { label: 'delivering', tone: '#10b981' }
          : telegram.last_delivery?.status === 'failed'
            ? { label: 'last send failed', tone: '#ef4444' }
            : { label: 'armed, nothing sent yet', tone: '#f59e0b' };

  async function handleBind(role: StationRoleName, identifier: string) {
    setBindError(null);
    setBusyRole(role);
    const err = await bindStationRole(role, identifier || null, profile?.id ?? null);
    if (err) setBindError(err);
    await Promise.all([refetchRoles(), refetchDevices()]);
    setBusyRole(null);
  }

  async function handleSaveChat() {
    const err = await setTelegramChatId(chatDraft.trim() || null);
    if (err) setBindError(err);
    else {
      setChatSaved(true);
      setTimeout(() => setChatSaved(false), 2500);
    }
    await Promise.all([refetchTelegram(), refetchDeliveries()]);
  }

  function refreshAll() {
    refetchDevices();
    refetchRoles();
    refetchEvents();
    refetchDeliveries();
    refetchTelegram();
  }

  const loading = devicesLoading || rolesLoading || eventsLoading;

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Hard Dashboard"
        description="The three physical stations, their real state, and the chain from a station press to the alert"
        icon={<Activity size={20} />}
        actions={
          <button onClick={refreshAll} className="btn-ghost">
            <RefreshCw size={14} />
            Refresh
          </button>
        }
      />

      {telegramOffReason && (
        <div className="rounded-lg border border-warning/40 bg-warning/10 px-4 py-3 flex items-start gap-3">
          <Send size={16} className="text-warning mt-0.5 shrink-0" />
          <div className="flex-1 min-w-0">
            <p className="text-sm font-semibold text-warning">TELEGRAM ALERTS ARE OFF</p>
            <p className="text-xs text-[#c9b48a] mt-1">
              Reason: {telegramOffReason}. Station events are still recorded, they still raise the
              alert on this page and in Alerts, and every one of them is marked{' '}
              <span className="font-mono">telegram · skipped</span>. What is missing is only the
              message to the phone, so a quiet phone right now means nothing was sent, not that
              nothing happened. Saving the bot token (one vault setting) and the chat id below
              clears this strip.
            </p>
          </div>
        </div>
      )}

      {/* The live alert: a station event from the last five minutes, nothing else. */}
      {liveAlert && (
        <div className="rounded-lg border border-critical/40 bg-critical/10 px-4 py-3 flex items-start gap-3 animate-fade-in">
          <span className="w-2.5 h-2.5 rounded-full bg-critical glow-dot animate-pulse mt-1.5" />
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-sm font-bold tracking-wide text-critical">STATION ALERT</span>
              <span className="text-[10px] font-mono text-[#8b9bb4] border border-border-subtle rounded px-1.5 py-0.5">
                {eventStation(liveAlert)}
              </span>
              {eventKind(liveAlert) && (
                <span className="text-[10px] font-mono text-primary">{eventKind(liveAlert)}</span>
              )}
              <SeverityBadge severity={liveAlert.severity} />
              <span className="text-[10px] text-[#8b9bb4]">{humanAge(newestAge)}</span>
            </div>
            <p className="text-sm text-[#e6edf5] mt-1">
              {liveAlert.description || liveAlert.attack_category}
            </p>
            <div className="flex items-center gap-2 mt-2 flex-wrap">
              <span className="badge bg-primary/10 text-primary border border-primary/20">
                <Bell size={11} /> on site
              </span>
              <DeliveryChip status={deliveryByEvent.get(liveAlert.id) ?? null} />
            </div>
          </div>
        </div>
      )}

      {bindError && (
        <div className="rounded-lg border border-error/30 bg-error/10 px-4 py-2 text-xs text-error">
          {bindError}
        </div>
      )}

      {loading ? (
        <LoadingState message="Reading station state..." />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          {STATIONS.map((station) => {
            const bound = stationOf(station.role);
            const device = deviceOf(bound?.station_identifier);
            const connected = bound ? isStationConnected(device, now) : false;
            const state: 'connected' | 'down' | 'unbound' = !bound
              ? 'unbound'
              : connected
                ? 'connected'
                : 'down';
            const stationEvents = eventsFor(bound?.station_identifier);
            const lastEvent = stationEvents[0];
            const last24h = stationEvents.filter(
              (ev) => now - new Date(ev.detected_at).getTime() < DAY_MS
            ).length;
            const age = heartbeatAgeMs(device, now);

            return (
              <div
                key={station.role}
                className="card p-5 flex flex-col gap-3 relative overflow-hidden"
                style={{ borderColor: state === 'connected' ? '#10b98155' : undefined }}
              >
                <div
                  className="absolute inset-x-0 top-0 h-0.5"
                  style={{ backgroundColor: station.accent, opacity: state === 'unbound' ? 0.25 : 0.8 }}
                />
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span
                      className="w-9 h-9 rounded-lg flex items-center justify-center"
                      style={{ backgroundColor: `${station.accent}1a`, color: station.accent }}
                    >
                      {station.icon}
                    </span>
                    <div>
                      <p className="text-sm font-semibold text-[#e6edf5]">{station.name}</p>
                      <p className="text-[11px] text-[#8b9bb4]" dir="rtl">{station.ar}</p>
                    </div>
                  </div>
                  <StateChip state={state} />
                </div>

                <p className="text-[11px] text-[#5a6a82] leading-relaxed">{station.what}</p>

                <div className="rounded-lg bg-base/50 border border-border-subtle p-3 space-y-1.5">
                  {!bound ? (
                    <p className="text-xs text-[#8b9bb4]">
                      No station identifier is bound to this role, so there is nothing to report.
                      Bind a station below to light this card up.
                    </p>
                  ) : (
                    <>
                      <div className="flex items-center justify-between">
                        <span className="text-[10px] uppercase tracking-wider text-[#5a6a82]">station</span>
                        <span className="text-xs font-mono text-[#e6edf5]">{bound.station_identifier}</span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-[10px] uppercase tracking-wider text-[#5a6a82]">heartbeat</span>
                        <span className={`text-xs font-mono ${connected ? 'text-success' : 'text-error'}`}>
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
                        <span className="text-[10px] uppercase tracking-wider text-[#5a6a82]">events / 24h</span>
                        <span className="text-xs font-mono text-[#e6edf5]">{last24h}</span>
                      </div>
                    </>
                  )}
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
                    No event recorded from this station yet.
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
                      disabled={busyRole === station.role}
                      onChange={(e) => handleBind(station.role, e.target.value)}
                    >
                      <option value="">— not bound —</option>
                      {bindableStations.map((s) => (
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
          })}
        </div>
      )}

      {/* The chain: what carries an event from a station to a phone. */}
      <div className="card p-5">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-sm font-semibold text-[#e6edf5]">The chain</h3>
          <span className="text-[10px] text-[#5a6a82] font-mono">station → platform → console → alert</span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <div className="rounded-lg bg-base/40 border border-border-subtle p-3">
            <div className="flex items-center gap-2 mb-1">
              {connectedCount > 0 ? <Wifi size={14} className="text-success" /> : <WifiOff size={14} className="text-error" />}
              <span className="text-xs font-semibold text-[#e6edf5]">Stations</span>
            </div>
            <p className="text-[11px] text-[#8b9bb4]">
              {connectedCount} of 3 connected · {boundCount} of 3 bound
            </p>
            <p className="text-[10px] text-[#5a6a82] mt-1">
              Connected means a heartbeat inside {Math.round(HEARTBEAT_FRESH_MS / 1000)}s.
            </p>
          </div>

          <div className="rounded-lg bg-base/40 border border-border-subtle p-3">
            <div className="flex items-center gap-2 mb-1">
              <Server size={14} className="text-primary" />
              <span className="text-xs font-semibold text-[#e6edf5]">Platform</span>
            </div>
            <p className="text-[11px] text-[#8b9bb4]">
              mode: <span className="font-mono text-[#e6edf5]">{platform.mode}</span>
            </p>
            <p className="text-[10px] text-[#5a6a82] mt-1">
              {platform.changedAt ? `set ${timeAgo(platform.changedAt)}` : 'no mode change recorded'}
            </p>
          </div>

          <div className="rounded-lg bg-base/40 border border-border-subtle p-3">
            <div className="flex items-center gap-2 mb-1">
              <Bell size={14} className="text-primary" />
              <span className="text-xs font-semibold text-[#e6edf5]">Console</span>
            </div>
            <p className="text-[11px] text-[#8b9bb4]">
              {eventsLastHour} station event{eventsLastHour === 1 ? '' : 's'} in the last hour
            </p>
            <p className="text-[10px] text-[#5a6a82] mt-1">
              {siteAlertsLastHour} site alert{siteAlertsLastHour === 1 ? '' : 's'} raised in the last hour
            </p>
          </div>

          <div className="rounded-lg bg-base/40 border border-border-subtle p-3">
            <div className="flex items-center gap-2 mb-1">
              <Send size={14} style={{ color: telegramState.tone }} />
              <span className="text-xs font-semibold text-[#e6edf5]">Telegram</span>
            </div>
            <p className="text-[11px]" style={{ color: telegramState.tone }}>
              {telegramState.label}
            </p>
            <p className="text-[10px] text-[#5a6a82] mt-1">
              {telegram?.last_delivery
                ? `last attempt ${timeAgo(telegram.last_delivery.at)}${telegram.last_delivery.detail ? ` · ${telegram.last_delivery.detail}` : ''}`
                : 'no attempt recorded yet'}
            </p>
          </div>
        </div>

        {canEdit && (
          <div className="mt-4 pt-4 border-t border-border-subtle">
            <label className="text-[10px] uppercase tracking-wider text-[#5a6a82] mb-1 block">
              Telegram chat id · one bot token is shared with the Cyctex bot, saved once as the vault secret
              <span className="font-mono text-[#8b9bb4]"> telegram_bot_token</span>
            </label>
            <div className="flex items-center gap-2">
              <input
                className="input-field text-xs font-mono max-w-xs"
                placeholder="e.g. 123456789"
                value={chatDraft}
                onChange={(e) => setChatDraft(e.target.value)}
              />
              <button onClick={handleSaveChat} className="btn-primary text-xs">
                Save
              </button>
              {chatSaved && <span className="text-[11px] text-success">saved</span>}
            </div>
            <p className="text-[10px] text-[#5a6a82] mt-1">
              The bot token itself is never typed into this page: it is stored in the database vault, and the
              alert sender reads it there.
            </p>
          </div>
        )}
      </div>

      {/* Everything the stations have reported, with what the alert did. */}
      <div className="card p-5">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-sm font-semibold text-[#e6edf5]">Station events and their alerts</h3>
          <span className="text-[10px] text-[#5a6a82] font-mono">security_events · source station*</span>
        </div>
        {events.length === 0 ? (
          <div className="flex items-start gap-3 rounded-lg bg-base/40 border border-border-subtle p-4">
            <Radio size={18} className="text-[#5a6a82] mt-0.5" />
            <p className="text-xs text-[#8b9bb4]">
              No station has reported an event yet. When one does, the row lands here within a second, the
              console raises an alert, and the Telegram line shows what happened to the message.
            </p>
          </div>
        ) : (
          <div className="flex flex-col gap-2 max-h-[420px] overflow-y-auto">
            {events.map((ev) => {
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
                      <span className="text-[10px] text-[#5a6a82]">{ev.status}</span>
                    </div>
                    <p className="text-sm text-[#e6edf5]">{ev.description || ev.attack_category}</p>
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

      <div className="rounded-lg border border-border-subtle bg-base/30 px-4 py-3 flex items-start gap-3">
        <AlertTriangle size={15} className="text-[#5a6a82] mt-0.5 shrink-0" />
        <p className="text-[11px] text-[#5a6a82] leading-relaxed">
          How this page decides what to show: connection comes from the heartbeat age (under{' '}
          {Math.round(HEARTBEAT_FRESH_MS / 1000)} seconds), not from the stored status column, so a board that
          went quiet is reported as not connected. Every row above is a real row in the platform database;
          nothing is simulated for the screen. A Telegram message that was not configured is recorded as
          skipped and never shown as delivered.
        </p>
      </div>
    </div>
  );
}
