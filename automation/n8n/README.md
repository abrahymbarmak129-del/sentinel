# Sentinel automation - run it on your own PC (free, no cloud account)

The n8n Cloud trial is over, so the workflow now runs on your Windows PC instead. Same four
steps, same file, no card and no subscription. This page assumes you have never used n8n
before: do the steps in order and do not skip step 6.

What the workflow does: a webhook receives the AI analyst's suggested response, a Code node
rejects anything that is not one of the five allowed action types and forces `status = pending`,
an HTTP Request node writes that row to Supabase, and the workflow answers the caller. It never
blocks, kills or changes anything by itself - a human still approves in Defense Control.

---

## Step 1 - check Node.js

Open PowerShell and run:

```powershell
node -v
```

You need **v22.22 or newer** (v24 is also fine). If you get "not recognized" or a lower number,
install the LTS build from <https://nodejs.org> and open a new PowerShell window afterwards.

## Step 2 - start n8n

```powershell
npx -y n8n@2.35.7
```

Leave this window open while you work - closing it stops the automation.

Why the version is pinned: `npx n8n` with no version now downloads an n8n that needs Node 24 and
refuses to start on Node 22. `2.35.7` is the newest release that runs on Node 22.22+ **and** on
Node 24, so it works whichever of the two you have. If you install Node 24 you may also use
`npx -y n8n@latest`.

The first run creates your local n8n database in `C:\Users\<you>\.n8n` and opens
<http://localhost:5678>. Create the owner account when it asks (any email and password you like -
it only ever lives on this PC). If Windows Firewall asks, you can click Cancel: everything here
is on localhost.

## Step 3 - import the workflow

In n8n: **Workflows -> ... menu -> Import from File** and pick

```
automation\n8n\sentinel-queue-pending-response.json
```

It imports **inactive** and shows two red credential warnings. That is expected: the file
deliberately carries no keys.

If n8n complains about the import itself: this file uses only built-in nodes -
`n8n-nodes-base.webhook` v2, `n8n-nodes-base.code` v2, `n8n-nodes-base.httpRequest` v4.2,
`n8n-nodes-base.respondToWebhook` v1.1 and four sticky notes - and all of them ship with n8n
2.35.7, so an import error almost always means a different n8n version is running (check
`node -v` and that the command still says `n8n@2.35.7`) or the JSON was edited by hand. Four
nodes plus a red credential warning is the expected result; a red credential warning is not an
import error, it is Step 4.

## Step 4 - create the two credentials

Credentials -> **Create Credential** -> search `Header Auth` -> do this twice.

**Credential 1 - name it exactly `Sentinel intake token`**

| Field | Value |
| --- | --- |
| Name | `X-Sentinel-Intake` |
| Value | a token you invent now, e.g. 24 random characters |

You will type the same token in Step 7, in the gateway's `N8N_INTAKE_TOKEN`. It stops anything
else on your PC from posting fake recommendations.

**Credential 2 - name it exactly `Supabase service_role (Sentinel)`**

| Field | Value |
| --- | --- |
| Name | `Authorization` |
| Value | `Bearer ` + your service_role key |

Get the key from the Supabase dashboard: open project `dxvzkmrxzuouzadqppor` -> **Project
Settings -> API** (in newer dashboards: **API Keys**) -> the **`service_role`** key, the long
one starting with `eyJ`. Copy it whole.

Two things that catch people out:

- It must be the `service_role` key, not `anon`. The edge function rejects the anon key with
  `401 The anon project key is not a user credential`.
- It must be the `eyJ...` key, not the newer `sb_secret_...` key. The deployed function compares
  the incoming token to its own `SUPABASE_SERVICE_ROLE_KEY` setting, which is the `eyJ` one.

Then open each of the two nodes and select the credential with the matching name
(`Receive Recommendation` -> `Sentinel intake token`, `Create Pending Sentinel Record` ->
`Supabase service_role (Sentinel)`). The red warnings disappear.

The key now lives in n8n's encrypted credential store on your PC. Never paste a key into a node
field or into this JSON file - exports would carry it.

## Step 5 - activate

Toggle **Active** (top right) to on. An inactive workflow's webhook does not listen in
production mode, which looks like "nothing happens".

## Step 6 - prove it works (2 minutes)

Open a **second** PowerShell window and run this, replacing the token with the one from Step 4:

```powershell
.\automation\n8n\test-workflow.ps1 -Token "your-intake-token"
```

(Or copy-paste the single request by hand:)

```powershell
Invoke-RestMethod -Method Post -Uri "http://localhost:5678/webhook/sentinel-response-intake" `
  -Headers @{ "X-Sentinel-Intake" = "your-intake-token" } -ContentType "application/json" `
  -Body '{"response_type":"raise_alert","details":{"test":"n8n-smoke-test"}}'
```

**Pass** looks like this:

1. PowerShell prints a response with `id`, `status` and no error.
2. In Supabase -> **Table Editor -> `automated_responses`**, the newest row has
   `response_type = raise_alert`, `status = pending`, `executed_by = n8n_automation_intake`,
   `details = {"test": "n8n-smoke-test"}`.

That row is the whole point: the workflow reached the real database. You can delete that one
test row afterwards; it is clearly labelled.

If it fails:

| What you see | What it means |
| --- | --- |
| `403 Authorization data is wrong` | the `X-Sentinel-Intake` value in the credential is not the token you sent |
| `401 ... anon project key` | credential 2 holds the anon key, not `service_role` |
| `500` / `ECONNREFUSED` | n8n is not running, or the workflow is not Active |
| `404 ... not registered` | wrong webhook path - the node's path must stay `sentinel-response-intake` |

## Step 7 - point the gateway at it

The gateway already knows how to hand its recommendations to this workflow. Start it with the
two settings in the same PowerShell window:

```powershell
cd gateway
$env:N8N_WEBHOOK_URL = "http://localhost:5678/webhook/sentinel-response-intake"
$env:N8N_INTAKE_TOKEN = "your-intake-token"
node defense\server.js
```

Now a detected attack goes model -> analyst -> this workflow -> a `pending` row -> your approval
in Defense Control. That is the end-to-end story for the demo.

## If n8n is not running during the demo

Worth knowing, because it decides whether you need to start n8n at all:

- **n8n running** (Steps 2-7): the row is written by the workflow. This is the real thing.
- **n8n not running, `N8N_WEBHOOK_URL` set**: the gateway logs `automation.error` and **no row is
  written**. The dashboard shows no pending automation entry.
- **`N8N_WEBHOOK_URL` not set at all**: the gateway uses its local intake queue, which validates
  the suggestion and logs it, but it still writes **no row** to Supabase.
- **`INGEST_URL` + `INGEST_TOKEN` set** (also accepted by the gateway): if the workflow cannot be
  reached, the gateway writes the same `pending` row straight to
  `/functions/v1/ingest/automated-response`. This is the safety net - set it before a demo:

```powershell
$env:INGEST_URL  = "https://dxvzkmrxzuouzadqppor.supabase.co/functions/v1/ingest"
$env:INGEST_TOKEN = "your-service-role-key"
```

## Costs

Zero. n8n Community Edition is free, runs on your machine, and needs no account or card.

## What is not in this folder

No keys, no tokens, no credential values. n8n exports never contain them, and the two
credentials above are created on your machine only.
