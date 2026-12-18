// Unified ingestion endpoint for external security components.
// Routes: security-event, classification, agent-analysis, automated-response,
// waf-event, blocked-ip, device-heartbeat, sensor-reading, hardware-alert,
// notification. This function records incoming data; it does not execute
// security actions or implement an approval API.

import { createClient, SupabaseClient } from 'npm:@supabase/supabase-js@2.57.4';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Client-Info, Apikey',
};

const supabaseUrl = Deno.env.get('SUPABASE_URL') ?? '';
const serviceRoleKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '';
const anonKey = Deno.env.get('SUPABASE_ANON_KEY') ?? '';

/**
 * The credentials this function accepts as "the service role".
 *
 * Supabase now issues project credentials through JWT signing keys and publishes them to edge
 * functions as a JSON dictionary in SUPABASE_SECRET_KEYS. Older projects still get the single
 * legacy key in SUPABASE_SERVICE_ROLE_KEY. Reading only the legacy variable is what broke
 * ingest on 2026-12-12: the project moved to signing keys, the variable stopped matching, and
 * every mirrored event was rejected with a 401 that the gateway swallowed. Accept both, so a
 * rotated or migrated key cannot silently stop the platform recording attacks again.
 */
function serviceCredentials(): string[] {
  const found: string[] = [];
  const push = (value: unknown) => {
    if (typeof value === 'string' && value.trim()) found.push(value.trim());
    else if (Array.isArray(value)) value.forEach(push);
    else if (value && typeof value === 'object') Object.values(value as Record<string, unknown>).forEach(push);
  };
  const raw = Deno.env.get('SUPABASE_SECRET_KEYS') ?? '';
  if (raw) {
    try {
      push(JSON.parse(raw));
    } catch {
      // Not the JSON dictionary; fall through to the legacy key.
    }
  }
  // Legacy service-role JWT used by already-deployed gateways. Supabase reserves the SUPABASE_
  // prefix for its own names, so this arrives as a custom secret instead of SUPABASE_SERVICE_ROLE_KEY.
  const legacyScopedKey = Deno.env.get('SENTINEL_LEGACY_SERVICE_KEY') ?? '';
  if (legacyScopedKey) push(legacyScopedKey);
  if (serviceRoleKey) push(serviceRoleKey);
  return found;
}

const serviceKeys = serviceCredentials();
const serviceKey = serviceKeys[0] ?? '';

const serviceClient = supabaseUrl && serviceKey
  ? createClient(supabaseUrl, serviceKey, { auth: { persistSession: false, autoRefreshToken: false } })
  : null;
const anonClient = supabaseUrl && anonKey
  ? createClient(supabaseUrl, anonKey, { auth: { persistSession: false, autoRefreshToken: false } })
  : null;

type JsonObject = Record<string, unknown>;
type RouteSpec = {
  table: string;
  required: string[];
  allowed: string[];
  uuids?: string[];
  dates?: string[];
  enums?: Record<string, readonly string[]>;
  strings?: string[];
  numbers?: string[];
  booleans?: string[];
  objects?: string[];
};

const attackCategories = ['brute_force', 'sql_injection', 'ddos', 'port_scanning', 'suspicious_login', 'unauthorized_access', 'other'] as const;
const severities = ['low', 'medium', 'high', 'critical'] as const;
const eventStatuses = ['open', 'investigating', 'resolved', 'false_positive'] as const;
const deviceStatuses = ['online', 'offline', 'error', 'maintenance'] as const;
const sensorTypes = ['motion', 'vibration', 'door', 'temperature', 'humidity', 'sound', 'gas', 'other'] as const;
const responseTypes = ['block_ip', 'terminate_session', 'raise_alert', 'isolate_asset', 'notify'] as const;
const responseStatuses = ['pending', 'executed', 'failed', 'skipped'] as const;
const notificationLevels = ['info', 'warning', 'critical'] as const;
const wafActions = ['blocked', 'monitored', 'logged'] as const;

const routes: Record<string, RouteSpec> = {
  'security-event': {
    table: 'security_events', required: ['source'],
    allowed: ['asset_id', 'source', 'attack_category', 'severity', 'status', 'source_ip', 'target_resource', 'description', 'raw_payload', 'detected_at'],
    uuids: ['asset_id'], dates: ['detected_at'],
    enums: { attack_category: attackCategories, severity: severities, status: eventStatuses },
    strings: ['source', 'source_ip', 'target_resource', 'description'], objects: ['raw_payload'],
  },
  classification: {
    table: 'attack_classifications', required: ['event_id', 'predicted_category', 'confidence_score'],
    allowed: ['event_id', 'predicted_category', 'confidence_score', 'model_name', 'model_version', 'features'],
    uuids: ['event_id'], enums: { predicted_category: attackCategories }, numbers: ['confidence_score'], strings: ['model_name', 'model_version'], objects: ['features'],
  },
  'agent-analysis': {
    table: 'ai_agent_analyses', required: ['event_id', 'recommended_action'],
    allowed: ['event_id', 'agent_name', 'agent_version', 'threat_assessment', 'recommended_action', 'reasoning', 'confidence_score'],
    uuids: ['event_id'], enums: { recommended_action: responseTypes }, numbers: ['confidence_score'], strings: ['agent_name', 'agent_version', 'threat_assessment', 'reasoning'],
  },
  'automated-response': {
    table: 'automated_responses', required: ['response_type'],
    allowed: ['event_id', 'analysis_id', 'response_type', 'status', 'target', 'details', 'executed_by', 'executed_at'],
    uuids: ['event_id', 'analysis_id'], dates: ['executed_at'], enums: { response_type: responseTypes, status: responseStatuses }, strings: ['target', 'executed_by'], objects: ['details'],
  },
  'waf-event': {
    table: 'waf_events', required: [],
    allowed: ['request_method', 'request_path', 'source_ip', 'matched_rule_id', 'rule_name', 'action_taken', 'payload_sample', 'severity'],
    uuids: ['matched_rule_id'], enums: { action_taken: wafActions, severity: severities }, strings: ['request_method', 'request_path', 'source_ip', 'rule_name', 'payload_sample'],
  },
  'blocked-ip': {
    table: 'blocked_ips', required: ['ip_address'],
    allowed: ['ip_address', 'reason', 'related_event_id', 'blocked_by', 'is_active', 'expires_at'],
    uuids: ['related_event_id'], dates: ['expires_at'], strings: ['ip_address', 'reason', 'blocked_by'], booleans: ['is_active'],
  },
  'device-heartbeat': {
    table: 'hardware_devices', required: ['station_identifier'],
    allowed: ['station_identifier', 'name', 'description', 'status', 'ip_address', 'firmware_version'],
    enums: { status: deviceStatuses }, strings: ['station_identifier', 'name', 'description', 'ip_address', 'firmware_version'],
  },
  'sensor-reading': {
    table: 'sensor_readings', required: ['device_id', 'sensor_type', 'value'],
    allowed: ['device_id', 'sensor_id', 'sensor_type', 'value', 'unit', 'is_alert', 'reading_metadata'],
    uuids: ['device_id', 'sensor_id'], enums: { sensor_type: sensorTypes }, numbers: ['value'], strings: ['unit'], booleans: ['is_alert'], objects: ['reading_metadata'],
  },
  'hardware-alert': {
    table: 'hardware_alerts', required: ['device_id', 'alert_type'],
    allowed: ['device_id', 'sensor_id', 'alert_type', 'severity', 'message', 'value'],
    uuids: ['device_id', 'sensor_id'], enums: { severity: severities }, numbers: ['value'], strings: ['alert_type', 'message'],
  },
  notification: {
    table: 'notifications', required: ['title', 'level'],
    allowed: ['user_id', 'level', 'title', 'message', 'related_event_id', 'is_read'],
    uuids: ['user_id', 'related_event_id'], enums: { level: notificationLevels }, strings: ['title', 'message'], booleans: ['is_read'],
  },
};

function jsonError(status: number, message: string) {
  return new Response(JSON.stringify({ error: message }), { status, headers: { ...corsHeaders, 'Content-Type': 'application/json' } });
}

function jsonResponse(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { ...corsHeaders, 'Content-Type': 'application/json' } });
}

function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isUuid(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}

function isDateTime(value: unknown): value is string {
  return typeof value === 'string'
    && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/i.test(value)
    && !Number.isNaN(Date.parse(value));
}

function validatePayload(routeName: string, spec: RouteSpec, value: unknown): JsonObject | string {
  if (!isObject(value)) return 'Request body must be a JSON object.';
  const body = value;
  const allowed = new Set(spec.allowed);
  for (const key of Object.keys(body)) {
    if (!allowed.has(key)) return `Unknown field: ${key}`;
  }
  for (const field of spec.required) {
    if (body[field] === undefined || body[field] === null) return `Missing required field: ${field}`;
    if (typeof body[field] === 'string' && body[field].trim().length === 0) return `${field} must not be empty.`;
  }
  for (const field of spec.uuids ?? []) {
    if (body[field] != null && !isUuid(body[field])) return `${field} must be a valid UUID.`;
  }
  for (const field of spec.dates ?? []) {
    if (body[field] != null && !isDateTime(body[field])) return `${field} must be a valid RFC 3339 date-time string.`;
  }
  for (const [field, choices] of Object.entries(spec.enums ?? {})) {
    if (body[field] != null && (typeof body[field] !== 'string' || !choices.includes(body[field] as never))) return `${field} must be one of: ${choices.join(', ')}.`;
  }
  for (const field of spec.strings ?? []) {
    if (body[field] != null && typeof body[field] !== 'string') return `${field} must be a string.`;
  }
  for (const field of spec.numbers ?? []) {
    if (body[field] != null && (typeof body[field] !== 'number' || !Number.isFinite(body[field]))) return `${field} must be a finite number.`;
  }
  for (const field of spec.booleans ?? []) {
    if (body[field] != null && typeof body[field] !== 'boolean') return `${field} must be a boolean.`;
  }
  for (const field of spec.objects ?? []) {
    if (body[field] != null && !isObject(body[field])) return `${field} must be a JSON object.`;
  }
  if (body.confidence_score != null && ((body.confidence_score as number) < 0 || (body.confidence_score as number) > 1)) {
    return 'confidence_score must be between 0 and 1.';
  }
  if (routeName === 'device-heartbeat' && typeof body.station_identifier === 'string' && body.station_identifier.trim().length === 0) {
    return 'station_identifier must not be empty.';
  }
  return body;
}

function mapDatabaseError(error: { code?: string }) {
  const code = error.code ?? '';
  if (code === '23505' || code === '23P01') return { status: 409, message: 'The request conflicts with an existing record.' };
  if (code.startsWith('22') || code === '23502' || code === '23503' || code === '23514') {
    return { status: 400, message: 'The request contains a value that violates a data constraint.' };
  }
  return { status: 500, message: 'Database operation failed.' };
}

async function authenticate(req: Request): Promise<{ ok: true; client: SupabaseClient; userId: string | null } | { ok: false; response: Response }> {
  const header = req.headers.get('Authorization') ?? '';
  if (!header.startsWith('Bearer ')) return { ok: false, response: jsonError(401, 'Expected Authorization: Bearer <credential>.') };
  const token = header.slice(7).trim();
  if (!token) return { ok: false, response: jsonError(401, 'Missing bearer credential.') };
  if (token === anonKey) return { ok: false, response: jsonError(401, 'The anon project key is not a user credential; use a signed-in user access token.') };
  if (serviceKeys.includes(token)) return { ok: true, client: serviceClient!, userId: null };
  if (!anonClient || !serviceClient) return { ok: false, response: jsonError(500, 'Server misconfiguration.') };

  const { data, error } = await anonClient.auth.getUser(token);
  if (error || !data.user) return { ok: false, response: jsonError(401, 'Invalid or expired access token.') };
  const { data: profile, error: profileError } = await serviceClient.from('profiles').select('role').eq('id', data.user.id).maybeSingle();
  if (profileError) return { ok: false, response: jsonError(500, 'Authorization verification failed.') };
  if (!profile || (profile.role !== 'admin' && profile.role !== 'analyst')) {
    return { ok: false, response: jsonError(403, 'Admin or analyst role required.') };
  }
  return { ok: true, client: serviceClient, userId: data.user.id };
}

async function auditIngest(route: string, table: string, userId: string | null) {
  try {
    if (!serviceClient) return;
    await serviceClient.from('system_logs').insert({
      level: 'audit', component: 'ingest_api', action: route,
      message: `Successful ingest to ${table}`, user_id: userId,
      details: { caller: userId ? 'user_session' : 'service_role' },
    });
  } catch {
    // Audit logging is best-effort and must never fail ingestion.
  }
}

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') return new Response(null, { status: 200, headers: corsHeaders });
  if (req.method !== 'POST') return jsonError(405, 'Method not allowed. Use POST.');
  if (!supabaseUrl || !serviceKeys.length || !anonKey || !serviceClient || !anonClient) return jsonError(500, 'Server misconfiguration.');

  try {
    const auth = await authenticate(req);
    if (!auth.ok) return auth.response;

    const url = new URL(req.url);
    const path = url.pathname.replace(/^\/functions\/v1\/ingest\/?/, '').replace(/^\/ingest\/?/, '');
    if (!path) return jsonError(400, 'Missing route. Append a resource name, e.g. /ingest/security-event.');
    const spec = routes[path];
    if (!spec) return jsonError(404, 'Unknown ingestion route.');

    let rawBody: unknown;
    try { rawBody = await req.json(); } catch { return jsonError(400, 'Request body must be valid JSON.'); }
    const checked = validatePayload(path, spec, rawBody);
    if (typeof checked === 'string') return jsonError(400, checked);

    if (path === 'device-heartbeat') {
      const { data, error } = await auth.client.rpc('ingest_device_heartbeat', { p_payload: checked });
      if (error) {
        const mapped = mapDatabaseError(error);
        return jsonError(mapped.status, mapped.message);
      }
      if (!isObject(data) || typeof data.created !== 'boolean' || !isObject(data.data)) return jsonError(500, 'Heartbeat operation returned an invalid result.');
      await auditIngest(path, spec.table, auth.userId);
      return jsonResponse(data.created ? 201 : 200, { success: true, data: data.data });
    }

    const { data, error } = await auth.client.from(spec.table).insert(checked).select().single();
    if (error) {
      const mapped = mapDatabaseError(error);
      return jsonError(mapped.status, mapped.message);
    }
    await auditIngest(path, spec.table, auth.userId);
    return jsonResponse(201, { success: true, data });
  } catch {
    return jsonError(500, 'Internal server error.');
  }
});
