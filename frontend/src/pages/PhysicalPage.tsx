import { useState } from 'react';
import {
  Cpu,
  Wifi,
  WifiOff,
  Activity,
  Vibrate,
  DoorOpen,
  Thermometer,
  Eye,
  Plus,
  Radio,
  AlertTriangle,
} from 'lucide-react';
import { SectionHeader } from '@/components/SectionHeader';
import { StatCard } from '@/components/StatCard';
import { LoadingState, EmptyState, ErrorState } from '@/components/States';
import { DeviceStatusBadge, SeverityBadge } from '@/components/Badges';
import { Sparkline } from '@/components/Charts';
import {
  useHardwareDevices,
  useSensorReadings,
  useHardwareAlerts,
  useStationEvents,
} from '@/hooks/useData';
import { useStationAutoClassify } from '@/hooks/useStationAutoClassify';
import { supabase } from '@/lib/supabase';
import { useAuth } from '@/context/AuthContext';
import { sensorTypeLabel, formatDateTime, timeAgo } from '@/lib/format';
import type { SensorType } from '@/types';

const SENSOR_ICONS: Record<SensorType, React.ReactNode> = {
  motion: <Eye size={16} />,
  vibration: <Vibrate size={16} />,
  door: <DoorOpen size={16} />,
  temperature: <Thermometer size={16} />,
  humidity: <Activity size={16} />,
  sound: <Radio size={16} />,
  gas: <AlertTriangle size={16} />,
  other: <Activity size={16} />,
};

export function PhysicalPage() {
  const { profile } = useAuth();
  const canEdit = profile?.role === 'admin' || profile?.role === 'analyst';
  const { data: devices, loading: devicesLoading, refetch: refetchDevices } = useHardwareDevices();
  const { data: readings, loading: readingsLoading } = useSensorReadings(200);
  const { data: alerts, loading: alertsLoading, refetch: refetchAlerts } = useHardwareAlerts(50);
  const { data: stationEvents, loading: stationEventsLoading } = useStationEvents(12);
  useStationAutoClassify(stationEvents);

  const [showRegister, setShowRegister] = useState(false);
  const [regForm, setRegForm] = useState({ name: '', stationIdentifier: '', description: '' });
  const [regError, setRegError] = useState<string | null>(null);
  const [regLoading, setRegLoading] = useState(false);
  const [selectedDevice, setSelectedDevice] = useState<string | null>(null);

  const onlineCount = devices.filter((d) => d.status === 'online').length;
  const offlineCount = devices.filter((d) => d.status === 'offline').length;
  const unackAlerts = alerts.filter((a) => !a.is_acknowledged).length;

  const deviceReadings = selectedDevice
    ? readings.filter((r) => r.device_id === selectedDevice).slice(0, 50)
    : readings.slice(0, 50);
  const deviceAlerts = selectedDevice
    ? alerts.filter((a) => a.device_id === selectedDevice)
    : alerts;

  async function handleRegister(e: React.FormEvent) {
    e.preventDefault();
    setRegError(null);
    setRegLoading(true);
    const { error } = await supabase.from('hardware_devices').insert({
      name: regForm.name,
      station_identifier: regForm.stationIdentifier,
      description: regForm.description || null,
      status: 'offline',
    });
    if (error) {
      setRegError(error.message);
    } else {
      setRegForm({ name: '', stationIdentifier: '', description: '' });
      setShowRegister(false);
      refetchDevices();
    }
    setRegLoading(false);
  }

  async function acknowledgeAlert(alertId: string) {
    const { error } = await supabase
      .from('hardware_alerts')
      .update({ is_acknowledged: true, acknowledged_at: new Date().toISOString() })
      .eq('id', alertId);
    if (!error) refetchAlerts();
  }

  // Build sparkline data per sensor type for selected device
  const sensorSeries: Record<string, number[]> = {};
  deviceReadings.forEach((r) => {
    const key = `${r.sensor_type}`;
    if (!sensorSeries[key]) sensorSeries[key] = [];
    sensorSeries[key].push(r.value);
  });

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Physical Security"
        description="ESP32 hardware monitoring — device connectivity, sensors, and physical alerts"
        icon={<Cpu size={20} />}
        actions={
          canEdit && (
            <button onClick={() => setShowRegister(true)} className="btn-primary">
              <Plus size={16} />
              Register Device
            </button>
          )
        }
      />

      {/* Stats */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          label="Total Devices"
          value={devices.length}
          icon={<Cpu size={20} />}
          accentColor="#00d4ff"
        />
        <StatCard
          label="Online"
          value={onlineCount}
          icon={<Wifi size={20} />}
          accentColor="#10b981"
          subtitle="ESP32 stations"
        />
        <StatCard
          label="Offline"
          value={offlineCount}
          icon={<WifiOff size={20} />}
          accentColor="#ef4444"
        />
        <StatCard
          label="Unack. Alerts"
          value={unackAlerts}
          icon={<AlertTriangle size={20} />}
          accentColor="#f59e0b"
        />
      </div>

      {/* Events reported by the ESP32 stations (security_events with a station source) */}
      <div className="card p-5">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-sm font-semibold text-[#e6edf5]">Station events</h3>
          <span className="text-[10px] text-[#5a6a82] font-mono">
            security_events · source station-*
          </span>
        </div>
        {stationEventsLoading ? (
          <LoadingState message="Loading station events..." />
        ) : stationEvents.length === 0 ? (
          <EmptyState
            icon={<Radio size={24} />}
            title="No station events yet"
            description="Motion, wrong code, access granted and emergency presses from the ESP32 stations appear here as soon as a station reports one."
          />
        ) : (
          <div className="flex flex-col gap-2 max-h-[420px] overflow-y-auto">
            {stationEvents.map((ev) => {
              const classification = (ev.attack_classifications ?? [])[0];
              const payload = (ev.raw_payload ?? {}) as Record<string, unknown>;
              const station =
                typeof payload.station === 'string' ? payload.station : ev.source;
              const kind =
                typeof payload.event === 'string' ? payload.event : null;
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
                      {kind && (
                        <span className="text-[10px] font-mono text-primary">{kind}</span>
                      )}
                      {classification && (
                        <span className="text-[10px] font-mono text-primary border border-primary/40 rounded px-1.5 py-0.5">
                          AI {classification.predicted_category}{' '}
                          {Math.round(Number(classification.confidence_score) * 100)}%
                        </span>
                      )}
                      <span className="text-[10px] text-[#5a6a82]">{ev.status}</span>
                    </div>
                    <p className="text-sm text-[#e6edf5]">
                      {ev.description || ev.attack_category}
                    </p>
                  </div>
                  <span className="text-[10px] text-[#5a6a82] font-mono whitespace-nowrap">
                    {timeAgo(ev.detected_at)}
                  </span>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Device grid */}
      <div className="card p-5">
        <h3 className="text-sm font-semibold text-[#e6edf5] mb-4">Registered Devices</h3>
        {devicesLoading ? (
          <LoadingState message="Loading devices..." />
        ) : devices.length === 0 ? (
          <EmptyState
            icon={<Cpu size={24} />}
            title="No hardware devices registered"
            description="Register ESP32 devices to begin monitoring physical security. Devices will send heartbeats and sensor readings to the platform via the documented API. Do not invent GPIO assignments or hardware specifications — register devices first, then connect the hardware."
            action={
              canEdit && (
                <button onClick={() => setShowRegister(true)} className="btn-primary">
                  <Plus size={16} />
                  Register your first device
                </button>
              )
            }
          />
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
            {devices.map((dev) => (
              <button
                key={dev.id}
                onClick={() => setSelectedDevice(selectedDevice === dev.id ? null : dev.id)}
                className={`text-left p-4 rounded-lg border transition-all ${
                  selectedDevice === dev.id
                    ? 'bg-primary/5 border-primary/40 card-glow'
                    : 'bg-base/40 border-border-subtle hover:border-border-default'
                }`}
              >
                <div className="flex items-center justify-between mb-2">
                  <span className="text-sm font-medium text-[#e6edf5]">{dev.name}</span>
                  <DeviceStatusBadge status={dev.status} />
                </div>
                <p className="text-xs text-[#5a6a82] font-mono">{dev.station_identifier}</p>
                {dev.description && <p className="text-xs text-[#8b9bb4] mt-1">{dev.description}</p>}
                {dev.ip_address && <p className="text-[10px] text-[#5a6a82] font-mono mt-1">IP: {dev.ip_address}</p>}
                {dev.last_heartbeat_at && (
                  <p className="text-[10px] text-[#5a6a82] mt-1">
                    Last heartbeat: {timeAgo(dev.last_heartbeat_at)}
                  </p>
                )}
                {dev.firmware_version && (
                  <p className="text-[10px] text-[#5a6a82] font-mono mt-1">FW: {dev.firmware_version}</p>
                )}
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Sensor readings + alerts for selected device */}
      {selectedDevice && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 animate-fade-in">
          <div className="card p-5">
            <h3 className="text-sm font-semibold text-[#e6edf5] mb-4">
              Sensor Readings {selectedDevice && `— ${devices.find((d) => d.id === selectedDevice)?.name ?? ''}`}
            </h3>
            {readingsLoading ? (
              <LoadingState message="Loading readings..." />
            ) : deviceReadings.length === 0 ? (
              <EmptyState
                icon={<Activity size={24} />}
                title="No sensor readings"
                description="Sensor data from this ESP32 device will appear here once the hardware begins sending readings. No data is fabricated."
              />
            ) : (
              <div className="flex flex-col gap-3">
                {Object.entries(sensorSeries).map(([sensorType, values]) => {
                  const latest = deviceReadings.find((r) => r.sensor_type === (sensorType as SensorType));
                  const icon = SENSOR_ICONS[sensorType as SensorType] ?? <Activity size={16} />;
                  return (
                    <div key={sensorType} className="p-3 rounded-lg bg-base/40 border border-border-subtle">
                      <div className="flex items-center justify-between mb-2">
                        <div className="flex items-center gap-2 text-primary">
                          {icon}
                          <span className="text-sm font-medium text-[#e6edf5]">{sensorTypeLabel(sensorType as SensorType)}</span>
                        </div>
                        <div className="flex items-center gap-2">
                          {latest?.is_alert && (
                            <span className="badge bg-warning/15 text-warning border border-warning/30">alert</span>
                          )}
                          <span className="text-sm font-mono text-[#e6edf5]">
                            {values[values.length - 1]?.toFixed(2)}{latest?.unit ? ` ${latest.unit}` : ''}
                          </span>
                        </div>
                      </div>
                      <div className="flex items-center justify-between">
                        <Sparkline data={values.slice(-20)} color="#00d4ff" width={200} height={30} />
                        <span className="text-[10px] text-[#5a6a82]">{values.length} readings</span>
                      </div>
                    </div>
                  );
                })}
                <div className="border-t border-border-subtle pt-3">
                  <h4 className="text-xs font-semibold text-[#5a6a82] uppercase tracking-wider mb-2">Recent Readings Log</h4>
                  <div className="max-h-40 overflow-y-auto flex flex-col gap-1">
                    {deviceReadings.slice(0, 15).map((r) => (
                      <div key={r.id} className="flex items-center justify-between text-[10px] font-mono text-[#5a6a82] py-0.5">
                        <span className="text-[#8b9bb4]">{sensorTypeLabel(r.sensor_type)}: {r.value}{r.unit ? ` ${r.unit}` : ''}</span>
                        <span>{timeAgo(r.recorded_at)}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>

          <div className="card p-5">
            <h3 className="text-sm font-semibold text-[#e6edf5] mb-4">Hardware Alerts</h3>
            {alertsLoading ? (
              <LoadingState message="Loading alerts..." />
            ) : deviceAlerts.length === 0 ? (
              <EmptyState
                icon={<AlertTriangle size={24} />}
                title="No hardware alerts"
                description="Physical security alerts (motion, vibration, door access, etc.) from this device will appear here."
              />
            ) : (
              <div className="flex flex-col gap-2 max-h-[500px] overflow-y-auto">
                {deviceAlerts.map((a) => (
                  <div key={a.id} className="p-3 rounded-lg bg-base/40 border border-border-subtle">
                    <div className="flex items-center justify-between mb-1">
                      <SeverityBadge severity={a.severity} />
                      {a.is_acknowledged ? (
                        <span className="badge bg-success/15 text-success border border-success/30">acknowledged</span>
                      ) : canEdit ? (
                        <button
                          onClick={() => acknowledgeAlert(a.id)}
                          className="text-xs text-primary hover:underline"
                        >
                          Acknowledge
                        </button>
                      ) : (
                        <span className="badge bg-warning/15 text-warning border border-warning/30">pending</span>
                      )}
                    </div>
                    <p className="text-sm text-[#e6edf5]">{a.alert_type}</p>
                    {a.message && <p className="text-xs text-[#8b9bb4] mt-1">{a.message}</p>}
                    {a.value !== null && (
                      <p className="text-[10px] font-mono text-[#5a6a82] mt-1">Value: {a.value}</p>
                    )}
                    <p className="text-[10px] text-[#5a6a82] mt-1 font-mono">{formatDateTime(a.created_at)}</p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* All alerts when no device selected */}
      {!selectedDevice && (
        <div className="card p-5">
          <h3 className="text-sm font-semibold text-[#e6edf5] mb-4">Recent Hardware Alerts</h3>
          {alertsLoading ? (
            <LoadingState message="Loading alerts..." />
          ) : alerts.length === 0 ? (
            <EmptyState
              icon={<AlertTriangle size={24} />}
              title="No hardware alerts"
              description="Physical security alerts from ESP32 devices will appear here. Select a device above to view its specific readings and alert history."
            />
          ) : (
            <div className="flex flex-col gap-2">
              {alerts.slice(0, 10).map((a) => {
                const dev = devices.find((d) => d.id === a.device_id);
                return (
                  <div key={a.id} className="flex items-center gap-3 p-3 rounded-lg bg-base/40 border border-border-subtle">
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 mb-1">
                        <SeverityBadge severity={a.severity} />
                        <span className="text-xs text-[#5a6a82]">{dev?.name ?? 'Unknown device'}</span>
                      </div>
                      <p className="text-sm text-[#e6edf5]">{a.alert_type}</p>
                      {a.message && <p className="text-xs text-[#8b9bb4] truncate">{a.message}</p>}
                    </div>
                    <span className="text-[10px] text-[#5a6a82] font-mono whitespace-nowrap">{timeAgo(a.created_at)}</span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Register device modal */}
      {showRegister && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="absolute inset-0 bg-black/60 backdrop-blur-sm" onClick={() => setShowRegister(false)} />
          <div className="relative card p-6 w-full max-w-md animate-fade-in">
            <h3 className="text-sm font-semibold text-[#e6edf5] mb-1">Register ESP32 Device</h3>
            <p className="text-xs text-[#8b9bb4] mb-4">Add a new hardware station to the monitoring platform.</p>
            {regError && <ErrorState message={regError} />}
            <form onSubmit={handleRegister} className="flex flex-col gap-3">
              <div>
                <label className="text-xs font-medium text-[#8b9bb4] uppercase tracking-wider">Device name</label>
                <input
                  type="text"
                  value={regForm.name}
                  onChange={(e) => setRegForm({ ...regForm, name: e.target.value })}
                  placeholder="Station 1 — Server Room"
                  className="input-field mt-1"
                  required
                />
              </div>
              <div>
                <label className="text-xs font-medium text-[#8b9bb4] uppercase tracking-wider">Station identifier</label>
                <input
                  type="text"
                  value={regForm.stationIdentifier}
                  onChange={(e) => setRegForm({ ...regForm, stationIdentifier: e.target.value })}
                  placeholder="ESP32-STATION-01"
                  className="input-field mt-1 font-mono"
                  required
                />
              </div>
              <div>
                <label className="text-xs font-medium text-[#8b9bb4] uppercase tracking-wider">Description (optional)</label>
                <textarea
                  value={regForm.description}
                  onChange={(e) => setRegForm({ ...regForm, description: e.target.value })}
                  placeholder="Monitoring server room entrance and safe..."
                  className="input-field mt-1 resize-none"
                  rows={3}
                />
              </div>
              <div className="flex items-center gap-2 mt-2">
                <button type="submit" disabled={regLoading} className="btn-primary flex-1">
                  {regLoading ? 'Registering...' : 'Register device'}
                </button>
                <button type="button" onClick={() => setShowRegister(false)} className="btn-ghost">
                  Cancel
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
