# Sentinel security model

What protects what, and how each claim was checked. Written 2026-12-18, when the console was
closed to anonymous readers and the WAF rule set was wired to the engine that runs.

## 1. Who can read the data

| Layer | Before | Now |
| --- | --- | --- |
| Console page | Opened straight into the dashboard ("Sentinel Demo"), no sign-in | Operator sign-in required; sign-up form removed |
| Database, anonymous role | `demo_read_anon` policies + full table grants: the publishable key inside the page could read `waf_events` and `security_events` from anywhere | No grants, no anonymous policies. Every table answers `permission denied` |
| Database, signed-in user | Any authenticated account read everything (`USING (true)`) | Row level security scoped to the caller's tenant |

`OPEN_ACCESS` in `frontend/src/lib/access.ts` is `false`. It is kept only as a local preview
switch; a deployed bundle must not have it on.

### Verified, as each role, against the live project

| Probe | Result |
| --- | --- |
| `anon` select on `waf_events`, `security_events`, `waf_rules`, `tenants`, `profiles` | `permission denied` (HTTP 401 through PostgREST) |
| `authenticated` account with no tenant row | 0 rows on every operational table |
| `authenticated` owner (`abrahymbarmak129@gmail.com`) | 98 `waf_events`, 14 `security_events`, 80 `system_logs`, 1 device |

Sign-ups are disabled at the Auth provider (`disable_signup: true`, and the dashboard shows
"Allow new users to sign up", "Allow manual linking" and "Allow anonymous sign-ins" all off).

## 2. Tenants

`public.tenants` holds one row per customer. Every operational table carries `tenant_id`
(not null, FK to `tenants`), and `public.current_tenant_id()` resolves the signed-in profile's
tenant. Read policies are `tenant_id = current_tenant_id()`; write policies add
`is_admin_or_analyst()`. A profile with no tenant resolves to null and therefore sees nothing,
which is the safe default for any account created outside the operator's control.

This is the groundwork, not a finished multi-tenant product: there is no tenant admin UI, no
per-tenant branding, and `profiles` still allows staff to see profiles inside their own tenant
only.

## 3. Audit trail

`waf_events` is append-only through the API: `INSERT`, `UPDATE` and `DELETE` are revoked from
`authenticated`, and a trigger refuses `UPDATE`/`DELETE` from every API role, including
`service_role`. Direct database administration (`postgres`) can still delete for retention.
The ingest function keeps `INSERT`, which is all it does.

The console's Audit Log page reads that table: time, verdict, rule, severity, method, path,
source IP, payload sample, filters and a CSV export.

## 4. WAF rule coverage

The rule set lives in `gateway/defense/waf.js` and is copied into the bundle by
`node frontend/scripts/export-rules.mjs`, so the console's "Active Rules" number is the engine's
own rule list and cannot drift from what blocks traffic. It used to read an empty `waf_rules`
table and display 0.

26 rules, 23 enforcing in normal mode, 3 in maximum mode, across eight OWASP Top 10 (2021)
categories: A01 broken access control, A02 cryptographic failures, A03 injection, A05 security
misconfiguration, A06 vulnerable components, A07 authentication failures, A08 integrity
failures, A10 SSRF.

`node gateway/defense/waf-rules.test.mjs` fires one payload per rule and asserts:

- 26/26 rules match their payload (`inspect()`),
- 26/26 return HTTP 403 through a running gateway,
- 0 false positives across 12 ordinary requests.

`docs/waf-rule-coverage.json` is the generated report the console quotes.

Two rule-engine fixes came out of that work: encoded-character rules now inspect the raw
request (normalising first is how `%3Cscript%3E` evaded them), and the maximum-mode rules are
tested at the maximum-mode threshold (30) rather than the normal one (70).

## 5. Deploy pipeline

`node frontend/scripts/build-pages.mjs` builds and inlines the console into a single
`index.html` for GitHub Pages. Inlining uses function replacements: `String.replace` interprets
`$$`, `$&` and friends in the replacement string, and a bundle contains those sequences
(React's `$$typeof`), which is how a blank page shipped once.

`gh-pages` carries `.nojekyll`. Without it GitHub runs Jekyll/Liquid over the bundle and the
build can fail or mangle the page.

## 6. What is not covered yet

- No deployed gateway: the Defense Control page takes the gateway address from the operator and
  saves it in that browser, but no public gateway URL exists in the build.
- No rate limiting or lockout on the console sign-in itself beyond what Supabase Auth provides.
- Tenant isolation is schema + RLS only; there is no tenant switcher or provisioning flow.
- The ingest edge function's credential check was fixed in the same pass (accepting the
  project's `SUPABASE_SECRET_KEYS` dictionary as well as the legacy single key); the end-to-end
  "attack moves the counter" proof depends on that deploy.
