# Proves the Sentinel automation works end to end, without anyone else's help.
# Usage:  .\automation\n8n\test-workflow.ps1 -Token "your-intake-token"
param(
  [string]$Token,
  [string]$BaseUrl = "http://localhost:5678"
)

if (-not $Token) {
  $Token = Read-Host "Paste the X-Sentinel-Intake token (the value of the 'Sentinel intake token' credential)"
}

$uri = "$BaseUrl/webhook/sentinel-response-intake"
$body = '{"response_type":"raise_alert","details":{"test":"n8n-smoke-test"}}'

Write-Host "POST $uri"
Write-Host "body: $body"
Write-Host ""

try {
  $r = Invoke-WebRequest -Method Post -Uri $uri `
    -Headers @{ "X-Sentinel-Intake" = $Token } `
    -ContentType "application/json" -Body $body -UseBasicParsing
  Write-Host "HTTP $($r.StatusCode) - the workflow accepted the request" -ForegroundColor Green
  Write-Host $r.Content
  Write-Host ""
  Write-Host "Now check Supabase -> Table Editor -> automated_responses."
  Write-Host "The newest row must show:"
  Write-Host "  response_type = raise_alert"
  Write-Host "  status        = pending"
  Write-Host "  executed_by   = n8n_automation_intake"
  Write-Host "  details       = {""test"": ""n8n-smoke-test""}"
  Write-Host ""
  Write-Host "That row is the proof. You can delete it afterwards."
}
catch {
  Write-Host "Request failed: $($_.Exception.Message)" -ForegroundColor Red
  if ($_.ErrorDetails.Message) { Write-Host $_.ErrorDetails.Message }
  Write-Host ""
  Write-Host "403 -> the X-Sentinel-Intake token in the credential is not this token."
  Write-Host "401 -> the second credential holds the anon key; it must be the service_role key."
  Write-Host "500 / connection refused -> n8n is not running, or the workflow is not Active."
  Write-Host "404 -> the webhook path is not sentinel-response-intake."
  exit 1
}
