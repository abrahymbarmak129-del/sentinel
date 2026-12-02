export type UserRole = 'admin' | 'analyst' | 'viewer';
export type EventSeverity = 'low' | 'medium' | 'high' | 'critical';
export type AttackCategory =
  | 'brute_force'
  | 'sql_injection'
  | 'ddos'
  | 'port_scanning'
  | 'suspicious_login'
  | 'unauthorized_access'
  | 'other';
export type EventStatus = 'open' | 'investigating' | 'resolved' | 'false_positive';
export type DeviceStatus = 'online' | 'offline' | 'error' | 'maintenance';
export type SensorType =
  | 'motion'
  | 'vibration'
  | 'door'
  | 'temperature'
  | 'humidity'
  | 'sound'
  | 'gas'
  | 'other';
export type ResponseType =
  | 'block_ip'
  | 'terminate_session'
  | 'raise_alert'
  | 'isolate_asset'
  | 'notify';
export type ResponseStatus = 'pending' | 'executed' | 'failed' | 'skipped';
export type NotificationLevel = 'info' | 'warning' | 'critical';
export type LogLevel = 'info' | 'warning' | 'error' | 'audit';

export interface Profile {
  id: string;
  email: string;
  full_name: string | null;
  role: UserRole;
  created_at: string;
  updated_at: string;
}

export interface MonitoredAsset {
  id: string;
  name: string;
  asset_type: string;
  endpoint: string | null;
  description: string | null;
  status: string;
  last_seen_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface HardwareDevice {
  id: string;
  name: string;
  station_identifier: string;
  description: string | null;
  status: DeviceStatus;
  firmware_version: string | null;
  ip_address: string | null;
  last_heartbeat_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface DeviceSensor {
  id: string;
  device_id: string;
  name: string;
  sensor_type: SensorType;
  unit: string | null;
  is_active: boolean;
  created_at: string;
}

export interface SecurityEvent {
  id: string;
  asset_id: string | null;
  source: string;
  attack_category: AttackCategory;
  severity: EventSeverity;
  status: EventStatus;
  source_ip: string | null;
  target_resource: string | null;
  description: string | null;
  raw_payload: Record<string, unknown> | null;
  detected_at: string;
  created_at: string;
}

export interface AttackClassification {
  id: string;
  event_id: string;
  predicted_category: AttackCategory;
  confidence_score: number;
  model_name: string | null;
  model_version: string | null;
  features: Record<string, unknown> | null;
  created_at: string;
}

export interface AiAgentAnalysis {
  id: string;
  event_id: string;
  agent_name: string | null;
  agent_version: string | null;
  threat_assessment: string | null;
  recommended_action: ResponseType;
  reasoning: string | null;
  confidence_score: number;
  created_at: string;
}

export interface AutomatedResponse {
  id: string;
  event_id: string | null;
  analysis_id: string | null;
  response_type: ResponseType;
  status: ResponseStatus;
  target: string | null;
  details: Record<string, unknown> | null;
  executed_by: string;
  executed_at: string | null;
  created_at: string;
}

export interface BlockedIp {
  id: string;
  ip_address: string;
  reason: string | null;
  related_event_id: string | null;
  blocked_by: string;
  is_active: boolean;
  created_at: string;
  expires_at: string | null;
}

export interface BlockedSession {
  id: string;
  session_identifier: string;
  user_identifier: string | null;
  reason: string | null;
  related_event_id: string | null;
  terminated_by: string;
  created_at: string;
}

export interface WafEvent {
  id: string;
  request_method: string | null;
  request_path: string | null;
  source_ip: string | null;
  matched_rule_id: string | null;
  rule_name: string | null;
  action_taken: string;
  payload_sample: string | null;
  severity: EventSeverity;
  created_at: string;
}

export interface WafRule {
  id: string;
  name: string;
  description: string | null;
  rule_type: string;
  pattern: string | null;
  action: string;
  is_enabled: boolean;
  priority: number;
  created_at: string;
  updated_at: string;
}

export interface SensorReading {
  id: string;
  device_id: string;
  sensor_id: string | null;
  sensor_type: SensorType;
  value: number;
  unit: string | null;
  is_alert: boolean;
  reading_metadata: Record<string, unknown> | null;
  recorded_at: string;
}

export interface HardwareAlert {
  id: string;
  device_id: string;
  sensor_id: string | null;
  alert_type: string;
  severity: EventSeverity;
  message: string | null;
  value: number | null;
  is_acknowledged: boolean;
  acknowledged_by: string | null;
  acknowledged_at: string | null;
  created_at: string;
}

export interface SecurityIncident {
  id: string;
  title: string;
  description: string | null;
  severity: EventSeverity;
  status: EventStatus;
  related_event_ids: string[];
  assigned_to: string | null;
  created_at: string;
  updated_at: string;
  resolved_at: string | null;
}

export interface NotificationItem {
  id: string;
  user_id: string | null;
  level: NotificationLevel;
  title: string;
  message: string | null;
  related_event_id: string | null;
  is_read: boolean;
  created_at: string;
}

export interface SystemLog {
  id: string;
  level: LogLevel;
  component: string;
  action: string | null;
  message: string;
  details: Record<string, unknown> | null;
  user_id: string | null;
  created_at: string;
}
