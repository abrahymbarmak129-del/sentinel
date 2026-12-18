# Sentinel - Cybersecurity Defense Platform (course project)

By Ibrahim Essam.

A layered, working defense platform: a real WAF gateway in front of a protected app,
a machine-learning traffic classifier, a live Supabase backend (auth, RLS, edge ingest),
and a defense-control dashboard. Built free-tier and local-first.

## Layout
- `frontend/` - Vite + React + TypeScript dashboard (Defense Control).
- `gateway/` - Node WAF gateway, demo protected app, Python classifier service, Dockerfile (all-in-one deploy).
- `supabase/` - Edge Function `ingest` and SQL migrations (schema, hardening, single-admin seed).
- `client/windows/` - the endpoint client: file content scanning, USB guard, reports to the same ingest route.
- `docs/` - Architecture and testing documents, real test result JSONs.

## Verified results (real runs)
- Random Forest classifier: 99.84% accuracy / 79.1% balanced accuracy on 504,473 held-out CIC-IDS2017 flows.
- WAF: 33/33 attack requests blocked, 0 benign requests banned (23/30 per-mode flow test).
- End-to-end: attack -> WAF 403 -> event row in Supabase -> visible on dashboard.

## Honest labels
- The LLM analyst step calls a real LLM through any OpenAI-compatible endpoint when `LLM_API_KEY`, `LLM_API_URL` and `LLM_MODEL` are set. The hosted demo runs on a free-tier Google AI Studio (Gemini) key, model `gemini-3.1-flash-lite`. With no key, or if the API call fails, it falls back to an offline template and every record is honestly labelled `source: "template"` vs `source: "llm"`.
- The n8n step is a local intake unless `N8N_WEBHOOK_URL` is set.
- Hardware stages (ESP32) are verified only where noted in docs; no invented pins.

## Secrets
No secrets in this repo. Runtime config goes in `.env` / `.env.local` (gitignored).
