import type {
  EventSeverity,
  AttackCategory,
  EventStatus,
  DeviceStatus,
  ResponseStatus,
  ResponseType,
  NotificationLevel,
  LogLevel,
  SensorType,
} from '@/types';

export function severityClasses(sev: EventSeverity): { badge: string; dot: string; text: string; ring: string } {
  switch (sev) {
    case 'critical':
      return { badge: 'bg-critical/15 text-critical border border-critical/30', dot: 'bg-critical', text: 'text-critical', ring: 'ring-critical/40' };
    case 'high':
      return { badge: 'bg-error/15 text-error border border-error/30', dot: 'bg-error', text: 'text-error', ring: 'ring-error/40' };
    case 'medium':
      return { badge: 'bg-warning/15 text-warning border border-warning/30', dot: 'bg-warning', text: 'text-warning', ring: 'ring-warning/40' };
    case 'low':
      return { badge: 'bg-success/15 text-success border border-success/30', dot: 'bg-success', text: 'text-success', ring: 'ring-success/40' };
  }
}

export function statusClasses(status: EventStatus): string {
  switch (status) {
    case 'open':
      return 'bg-error/15 text-error border border-error/30';
    case 'investigating':
      return 'bg-warning/15 text-warning border border-warning/30';
    case 'resolved':
      return 'bg-success/15 text-success border border-success/30';
    case 'false_positive':
      return 'bg-white/5 text-[#8b9bb4] border border-white/10';
  }
}

export function deviceStatusClasses(status: DeviceStatus): { badge: string; dot: string } {
  switch (status) {
    case 'online':
      return { badge: 'bg-success/15 text-success border border-success/30', dot: 'bg-success' };
    case 'offline':
      return { badge: 'bg-white/5 text-[#8b9bb4] border border-white/10', dot: 'bg-[#5a6a82]' };
    case 'error':
      return { badge: 'bg-error/15 text-error border border-error/30', dot: 'bg-error' };
    case 'maintenance':
      return { badge: 'bg-warning/15 text-warning border border-warning/30', dot: 'bg-warning' };
  }
}

export function responseStatusClasses(status: ResponseStatus): string {
  switch (status) {
    case 'executed':
      return 'bg-success/15 text-success border border-success/30';
    case 'pending':
      return 'bg-warning/15 text-warning border border-warning/30';
    case 'failed':
      return 'bg-error/15 text-error border border-error/30';
    case 'skipped':
      return 'bg-white/5 text-[#8b9bb4] border border-white/10';
  }
}

export function categoryLabel(cat: AttackCategory): string {
  switch (cat) {
    case 'brute_force': return 'Brute Force';
    case 'sql_injection': return 'SQL Injection';
    case 'ddos': return 'DDoS';
    case 'port_scanning': return 'Port Scanning';
    case 'suspicious_login': return 'Suspicious Login';
    case 'unauthorized_access': return 'Unauthorized Access';
    case 'other': return 'Other';
  }
}

export function responseLabel(r: ResponseType): string {
  switch (r) {
    case 'block_ip': return 'Block IP';
    case 'terminate_session': return 'Terminate Session';
    case 'raise_alert': return 'Raise Alert';
    case 'isolate_asset': return 'Isolate Asset';
    case 'notify': return 'Notify';
  }
}

export function notificationClasses(level: NotificationLevel): string {
  switch (level) {
    case 'critical': return 'bg-critical/15 text-critical border border-critical/30';
    case 'warning': return 'bg-warning/15 text-warning border border-warning/30';
    case 'info': return 'bg-primary/15 text-primary border border-primary/30';
  }
}

export function logLevelClasses(level: LogLevel): string {
  switch (level) {
    case 'error': return 'bg-error/15 text-error border border-error/30';
    case 'warning': return 'bg-warning/15 text-warning border border-warning/30';
    case 'audit': return 'bg-primary/15 text-primary border border-primary/30';
    case 'info': return 'bg-white/5 text-[#8b9bb4] border border-white/10';
  }
}

export function sensorTypeLabel(t: SensorType): string {
  return t.charAt(0).toUpperCase() + t.slice(1);
}

export function timeAgo(iso: string): string {
  const date = new Date(iso);
  const now = new Date();
  const seconds = Math.floor((now.getTime() - date.getTime()) / 1000);

  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `${days}d ago`;
  return date.toLocaleDateString();
}

export function formatDateTime(iso: string): string {
  return new Date(iso).toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}
