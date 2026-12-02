import type { EventSeverity, EventStatus, DeviceStatus, ResponseStatus, NotificationLevel, LogLevel, AttackCategory } from '@/types';
import {
  severityClasses,
  statusClasses,
  deviceStatusClasses,
  responseStatusClasses,
  notificationClasses,
  logLevelClasses,
  categoryLabel,
} from '@/lib/format';

export function SeverityBadge({ severity }: { severity: EventSeverity }) {
  const c = severityClasses(severity);
  return (
    <span className={`badge ${c.badge}`}>
      <span className={`w-1.5 h-1.5 rounded-full ${c.dot} glow-dot`} />
      {severity}
    </span>
  );
}

export function StatusBadge({ status }: { status: EventStatus }) {
  return <span className={`badge ${statusClasses(status)}`}>{status.replace('_', ' ')}</span>;
}

export function DeviceStatusBadge({ status }: { status: DeviceStatus }) {
  const c = deviceStatusClasses(status);
  return (
    <span className={`badge ${c.badge}`}>
      <span className={`w-1.5 h-1.5 rounded-full ${c.dot} ${status === 'online' ? 'glow-dot animate-pulse-slow' : ''}`} />
      {status}
    </span>
  );
}

export function ResponseStatusBadge({ status }: { status: ResponseStatus }) {
  return <span className={`badge ${responseStatusClasses(status)}`}>{status}</span>;
}

export function NotificationLevelBadge({ level }: { level: NotificationLevel }) {
  return <span className={`badge ${notificationClasses(level)}`}>{level}</span>;
}

export function LogLevelBadge({ level }: { level: LogLevel }) {
  return <span className={`badge ${logLevelClasses(level)}`}>{level}</span>;
}

export function CategoryBadge({ category }: { category: AttackCategory }) {
  return (
    <span className="badge bg-primary/10 text-primary border border-primary/20">
      {categoryLabel(category)}
    </span>
  );
}
