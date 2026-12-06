# n8n automation backups

Backups of the n8n workflows that drive Sentinel's automation step, kept in the repo so
they survive the n8n instance going away.

## What is in here

| File | What it is |
| --- | --- |
| `sentinel-queue-pending-response.json` | The `Sentinel - Queue Pending Response` workflow, as an n8n export (8 nodes: webhook intake, a validation Code node, one HTTP Request node, a respond node, 4 sticky notes). This is the copy to import. |
| `n8n-cloud-all-4-workflows-backup-2026-12-02-5f5c1f0b.zip` | Raw export of **all four** workflows from the n8n Cloud instance (`ibrahim777`) taken 2026-12-02, unmodified. Filenames carry the n8n workflow IDs. The Sentinel workflow inside it is the older copy with the broken URL; the JSON above is the same workflow with only that URL corrected (one-line diff). |

The other three workflows in the zip are the Telegram + Gemini chat experiments
(`My workflow`, `My workflow 2`, `My workflow 3`). They are kept for completeness, not used
by the Sentinel platform.

## Credentials are NOT included

n8n exports never contain credential values, and these files do not either. Nodes that need
auth carry only a *reference* (credential ID + name) from the original instance, which means
nothing in a fresh instance:

- `Telegram account` (Telegram Trigger / Send a text message nodes, in the three chat workflows)
- `Google Gemini(PaLM) Api account` (Google Gemini Chat Model nodes)
- the Header Auth credential for the Supabase ingest call (not bound in the export at all)

After importing you have to create each credential in the new instance and select it on the
node. Nothing secret belongs in these files: keep keys in n8n credentials or `.env`, never in
the JSON.

### The one credential the Sentinel workflow actually needs

The HTTP Request node `Create Pending Sentinel Record` uses Header Auth. The edge function
(`supabase/functions/ingest/index.ts`) accepts `Authorization: Bearer <service_role key>`, or
a signed-in user's access token whose profile role is `admin` or `analyst`. It explicitly
rejects the anon key with a 401, so an anon-key credential will not work.

In n8n: **Credentials → New → Header Auth**, Name `Authorization`, Value
`Bearer <service_role key>`. Then select it on that node.

The webhook node `Receive Recommendation` also uses Header Auth (the sticky notes call the
token `X-Sentinel-Intake`), and the export has no credential bound to it. Create a second
Header Auth credential for it, or the node stays unconfigured after import.

## Backend URL

The workflow posts to:

```
https://dxvzkmrxzuouzadqppor.supabase.co/functions/v1/ingest/automated-response
```

The exported copy pointed at `https://cwvsuiognpsqtxixlaky.supabase.co/...`, which is not a
live project: that hostname has no DNS record. `dxvzkmrxzuouzadqppor` is the project the
deployed dashboard talks to (the built bundle on
`https://abrahymbarmak129-del.github.io/sentinel/` contains `https://dxvzkmrxzuouzadqppor.supabase.co`),
and the `ingest` function is deployed there (a bare GET returns
`401 UNAUTHORIZED_NO_AUTH_HEADER` from the function itself). The route segment
`automated-response` matches the `routes` table in `supabase/functions/ingest/index.ts`.

If the project is ever moved, change this one URL in the HTTP Request node.

## Re-import into a fresh n8n instance

1. Sign in to the new n8n instance (Cloud or self-hosted).
2. **Workflows → ⋯ menu → Import from File**, pick `sentinel-queue-pending-response.json`.
   (Older versions: the *Import from File* button on the empty workflows list. You can also
   drag the file onto the canvas.)
3. Open `Receive Recommendation` → set the webhook path if you want something other than
   `sentinel-response-intake` → create/select its Header Auth credential.
4. Open `Create Pending Sentinel Record` → create/select the `Authorization: Bearer
   <service_role key>` Header Auth credential → confirm the URL is the `dxvzkmrxzuouzadqppor`
   one.
5. Save. The workflow imports **inactive**; leave it inactive until you are ready to receive
   real recommendations.
6. Smoke test before activating: send a POST to `<n8n>/webhook/sentinel-response-intake`
   with the intake header and a body like
   `{"response_type":"raise_alert","details":{"test":"n8n-smoke-test"}}`. The Code node
   accepts that without an `event_id`/`analysis_id` on purpose. Expect a 201 and a new
   `pending` row in `automated_responses`.
7. Only then activate. The workflow never executes a security action: it writes a `pending`
   row, and a human still approves it in the dashboard (Defense Control).

The four-workflow zip is imported the same way, one JSON at a time (unzip first); n8n Cloud
does not import a zip in one go.
