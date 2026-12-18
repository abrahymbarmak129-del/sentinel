import {
  Activity,
  ShieldAlert,
  ShieldX,
  Server,
  Cpu,
  AlertTriangle,
  ArrowRight,
  Bell,
} from 'lucide-react';
import { StatCard } from '@/components/StatCard';
import { SectionHeader } from '@/components/SectionHeader';
import { LoadingState, EmptyState } from '@/components/States';
import { SeverityBadge, StatusBadge, CategoryBadge, DeviceStatusBadge } from '@/components/Badges';
import { BarChart, DonutChart } from '@/components/Charts';
import { useDashboardStats, useSecurityEvents, useSecurityIncidents, useHardwareDevices } from '@/hooks/useData';
import { categoryLabel, timeAgo } from '@/lib/format';
import type { PageId } from '@/components/AppShell';
import type { AttackCategory } from '@/types';

interface DashboardProps {
  onNavigate: (page: PageId) => void;
}

export function DashboardPage({ onNavigate }: DashboardProps) {
  const { stats } = useDashboardStats();
  const { data: events, loading: eventsLoading } = useSecurityEvents(8);
  const { data: incidents, loading: incidentsLoading } = useSecurityIncidents(5);
  const { data: devices, loading: devicesLoading } = useHardwareDevices();

  const categoryCounts = events.reduce<Record<string, number>>((acc, e) => {
    acc[e.attack_category] = (acc[e.attack_category] ?? 0) + 1;
    return acc;
  }, {});
  const categoryData = (Object.entries(categoryCounts) as [AttackCategory, number][])
    .map(([cat, value]) => ({ label: categoryLabel(cat), value }))
    .slice(0, 6);

  const severityData = [
    { label: 'Critical', value: events.filter((e) => e.severity === 'critical').length, color: '#dc2626' },
    { label: 'High', value: events.filter((e) => e.severity === 'high').length, color: '#ef4444' },
    { label: 'Medium', value: events.filter((e) => e.severity === 'medium').length, color: '#f59e0b' },
    { label: 'Low', value: events.filter((e) => e.severity === 'low').length, color: '#10b981' },
  ];

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Security Operations Dashboard"
        description="Unified view of cybersecurity and physical security status"
        icon={<Activity size={20} />}
        actions={
          <button onClick={() => onNavigate('alerts')} className="btn-ghost">
            <Bell size={16} />
            View alerts
          </button>
        }
      />

      {/* Stat cards */}
      <div className="grid grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        <StatCard
          label="Security Events"
          value={stats.totalEvents}
          icon={<ShieldAlert size={20} />}
          accentColor="#00d4ff"
          subtitle="All time"
        />
        <StatCard
          label="Critical Alerts"
          value={stats.criticalAlerts}
          icon={<AlertTriangle size={20} />}
          accentColor="#dc2626"
          subtitle="Unresolved"
        />
        <StatCard
          label="Blocked IPs"
          value={stats.blockedIps}
          icon={<ShieldX size={20} />}
          accentColor="#ef4444"
          subtitle="Active blocks"
        />
        <StatCard
          label="Monitored Assets"
          value={stats.activeAssets}
          icon={<Server size={20} />}
          accentColor="#14b8a6"
          subtitle="Active"
        />
        <StatCard
          label="Online Devices"
          value={stats.onlineDevices}
          icon={<Cpu size={20} />}
          accentColor="#10b981"
          subtitle="Heartbeat under 2 min"
        />
        <StatCard
          label="Open Incidents"
          value={stats.openIncidents}
          icon={<AlertTriangle size={20} />}
          accentColor="#f59e0b"
          subtitle="Requires attention"
        />
      </div>

      {/* Charts row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="card p-5 lg:col-span-2">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold text-[#e6edf5]">Events by Attack Category</h3>
              <p className="text-xs text-[#5a6a82]">Distribution of recent security events</p>
            </div>
          </div>
          {eventsLoading ? (
            <LoadingState message="Loading chart..." />
          ) : categoryData.length === 0 ? (
            <EmptyState
              icon={<ShieldAlert size={24} />}
              title="No security events yet"
              description="Once the AI model or WAF starts sending detection data, attack categories will appear here."
            />
          ) : (
            <BarChart data={categoryData} height={200} />
          )}
        </div>

        <div className="card p-5">
          <div className="mb-4">
            <h3 className="text-sm font-semibold text-[#e6edf5]">Severity Distribution</h3>
            <p className="text-xs text-[#5a6a82]">Recent events by severity</p>
          </div>
          {eventsLoading ? (
            <LoadingState message="Loading..." />
          ) : severityData.every((d) => d.value === 0) ? (
            <EmptyState
              icon={<Activity size={24} />}
              title="No data"
              description="Severity data will appear when events are recorded."
            />
          ) : (
            <DonutChart data={severityData} size={150} />
          )}
        </div>
      </div>

      {/* Recent events + incidents */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="card p-5 lg:col-span-2">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold text-[#e6edf5]">Recent Security Events</h3>
              <p className="text-xs text-[#5a6a82]">Latest detected threats</p>
            </div>
            <button
              onClick={() => onNavigate('cyber')}
              className="flex items-center gap-1 text-xs text-primary hover:underline"
            >
              View all <ArrowRight size={12} />
            </button>
          </div>
          {eventsLoading ? (
            <LoadingState message="Loading events..." />
          ) : events.length === 0 ? (
            <EmptyState
              icon={<ShieldAlert size={24} />}
              title="No security events recorded"
              description="Security events will appear here once the AI model, WAF, or manual reporting feeds data into the platform."
            />
          ) : (
            <div className="flex flex-col gap-2">
              {events.map((event) => (
                <div
                  key={event.id}
                  className="flex items-center gap-3 p-3 rounded-lg bg-base/40 border border-border-subtle hover:border-border-default transition-colors"
                >
                  <div className="flex flex-col items-start gap-1.5 flex-1 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <CategoryBadge category={event.attack_category} />
                      <SeverityBadge severity={event.severity} />
                      <StatusBadge status={event.status} />
                    </div>
                    <p className="text-sm text-[#8b9bb4] truncate">
                      {event.description || event.target_resource || 'No description'}
                    </p>
                    <div className="flex items-center gap-3 text-[10px] text-[#5a6a82] font-mono">
                      {event.source_ip && <span>IP: {event.source_ip}</span>}
                      <span>{timeAgo(event.detected_at)}</span>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="card p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold text-[#e6edf5]">Open Incidents</h3>
              <p className="text-xs text-[#5a6a82]">Requires investigation</p>
            </div>
          </div>
          {incidentsLoading ? (
            <LoadingState message="Loading..." />
          ) : incidents.length === 0 ? (
            <EmptyState
              icon={<AlertTriangle size={24} />}
              title="No open incidents"
              description="Security incidents will be listed here when they are created."
            />
          ) : (
            <div className="flex flex-col gap-2">
              {incidents.map((inc) => (
                <div
                  key={inc.id}
                  className="p-3 rounded-lg bg-base/40 border border-border-subtle"
                >
                  <div className="flex items-center gap-2 mb-1">
                    <SeverityBadge severity={inc.severity} />
                    <StatusBadge status={inc.status} />
                  </div>
                  <p className="text-sm text-[#e6edf5] font-medium truncate">{inc.title}</p>
                  <p className="text-[10px] text-[#5a6a82] mt-1">{timeAgo(inc.created_at)}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Device status */}
      <div className="card p-5">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-sm font-semibold text-[#e6edf5]">Hardware Device Status</h3>
            <p className="text-xs text-[#5a6a82]">ESP32 physical security stations</p>
          </div>
          <button
            onClick={() => onNavigate('physical')}
            className="flex items-center gap-1 text-xs text-primary hover:underline"
          >
            View details <ArrowRight size={12} />
          </button>
        </div>
        {devicesLoading ? (
          <LoadingState message="Loading devices..." />
        ) : devices.length === 0 ? (
          <EmptyState
            icon={<Cpu size={24} />}
            title="No hardware devices registered"
            description="ESP32 devices will appear here once they are registered and begin sending heartbeats. Register devices from the Physical Security page."
            action={
              <button onClick={() => onNavigate('physical')} className="btn-primary">
                Go to Physical Security <ArrowRight size={14} />
              </button>
            }
          />
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
            {devices.map((dev) => (
              <div key={dev.id} className="p-4 rounded-lg bg-base/40 border border-border-subtle">
                <div className="flex items-center justify-between mb-2">
                  <span className="text-sm font-medium text-[#e6edf5]">{dev.name}</span>
                  <DeviceStatusBadge status={dev.status} />
                </div>
                <p className="text-xs text-[#5a6a82] font-mono">{dev.station_identifier}</p>
                {dev.last_heartbeat_at && (
                  <p className="text-[10px] text-[#5a6a82] mt-1">
                    Last heartbeat: {timeAgo(dev.last_heartbeat_at)}
                  </p>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
