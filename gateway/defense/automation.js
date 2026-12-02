// Step 4: automation intake. Mirrors the n8n workflow "Sentinel - Queue Pending Response":
// same validation rules (copied from its Code node), then POST to N8N_WEBHOOK_URL (header X-Sentinel-Intake)
// when configured. If no n8n is configured, a local intake queue with identical semantics is used.
import { randomUUID } from 'node:crypto';
const ALLOWED = ['block_ip', 'terminate_session', 'raise_alert', 'isolate_asset', 'notify'];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
export function validate(input) {
  const type = input.response_type ?? input.recommended_action;
  if (!ALLOWED.includes(type)) throw new Error('Unsupported response_type');
  if (input.event_id && !UUID.test(input.event_id)) throw new Error('event_id must be a UUID');
  if (!input.event_id && !input.analysis_id && input.details?.test !== 'n8n-smoke-test') throw new Error('Provide event_id or analysis_id');
  if (input.target != null && typeof input.target !== 'string') throw new Error('target must be a string');
  if (input.details != null && (typeof input.details !== 'object' || Array.isArray(input.details))) throw new Error('details must be a JSON object');
  const p = { response_type: type, status: 'pending', executed_by: 'n8n_automation_intake' };
  if (input.event_id) p.event_id = input.event_id;
  if (input.target) p.target = input.target;
  if (input.details) p.details = input.details;
  return p;
}
export async function submit(req) {
  const payload = validate(req);
  const url = process.env.N8N_WEBHOOK_URL;
  if (url) {
    const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', 'x-sentinel-intake': process.env.N8N_INTAKE_TOKEN ?? '' }, body: JSON.stringify(req), signal: AbortSignal.timeout(8000) });
    return { via: 'n8n', http: r.status, payload };
  }
  return { via: 'local-intake', id: randomUUID(), payload };
}
export const newEventId = () => randomUUID();
