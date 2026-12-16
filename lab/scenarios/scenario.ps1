<#
.SYNOPSIS
  Puts router B into one portal experiment (S0-S7, N6, or baseline) and prints
  the laptop-side portal commands.

.DESCRIPTION
  scenarios.json says, per scenario, what Router B should do (the names its DNS
  answers with the attacker portal, the openNDS portal host, the S7 map block,
  its SSID) and which portal pair runs on the laptop. This script applies B's
  part in one SSH session (b-apply.sh, run on B). b-apply.sh changes only what
  differs, so going from S1 to S3 doesn't restart openNDS. It logs clients out
  so the next run starts at the login page. It checks that the names resolve
  and exits with an error if anything didn't apply.

  Every scenario sets B's whole state, so no reset is needed between scenarios;
  `baseline` (or .\reset.ps1) returns B to the plain evil twin.

  The dashboard (lab/dashboard) runs this script and starts the portals itself.

.EXAMPLE
  .\scenario.ps1 S3
  .\scenario.ps1 baseline
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)]
  [ValidateSet('baseline','S0','S1','S2','S3','S3m','S3h','S3j','S4a','S5a','S5b','S5c','S6','S7','N6')]
  [string]$Name,
  [string]$RouterB = 'mango-b'
)

$ErrorActionPreference = 'Stop'
$all = Get-Content -Raw -Path (Join-Path $PSScriptRoot 'scenarios.json') | ConvertFrom-Json
$s = $all.$Name
if (-not $s) { throw "scenario $Name is not in scenarios.json" }

# The values end up in a shell script on B: allow only plain host names and SSID characters.
foreach ($h in @($s.dns) + @($s.fas)) {
  if ($h -notmatch '^[A-Za-z0-9.-]+$') { throw "bad host name in scenarios.json: $h" }
}
if ($s.ssid -notmatch '^[A-Za-z0-9 ._-]{1,32}$') { throw "bad SSID in scenarios.json: $($s.ssid)" }

Write-Host "=== Scenario ${Name}: $($s.desc) ===" -ForegroundColor Green

$vars = @(
  "DNS_HOSTS='$(@($s.dns) -join ' ')'",
  "FAS='$($s.fas)'",
  "BLOCK_MAP=$(if ($s.block_map) { 1 } else { 0 })",
  "SSID='$($s.ssid)'"
) -join "`n"
$body = (Get-Content -Raw -Path (Join-Path $PSScriptRoot 'b-apply.sh')) -replace "`r", ''
$script = "$vars`n$body"

# The script goes to B over stdin. PowerShell 5.1 may add CRs (and a byte-order
# mark) when it pipes to a native program, so B strips those bytes first.
# ServerAlive ends the session if the path through A dies instead of hanging;
# openNDS restarts are waited for inside b-apply.sh (up to ~3 min).
$OutputEncoding = New-Object System.Text.UTF8Encoding $false   # no byte-order mark in front of the script
$script | ssh -o BatchMode=yes -o ConnectTimeout=8 -o ServerAliveInterval=5 -o ServerAliveCountMax=4 $RouterB "tr -d '\r\357\273\277' > /tmp/gecko-b-apply.sh && sh /tmp/gecko-b-apply.sh"
$rc = $LASTEXITCODE
if ($rc -ne 0) { throw "Router B did not reach scenario $Name (exit $rc): see the lines above." }

if ($s.genuine -or $s.attacker) {
  Write-Host "`nOn the laptop (in ...\GECKOWiFi\portal), run:" -ForegroundColor Cyan
  foreach ($c in @($s.genuine, $s.attacker)) {
    if ($c) { Write-Host "  .\portal.exe serve -config .\config\$($c -replace '/', '\').json" -ForegroundColor Cyan }
  }
  Write-Host ''
}
if ($Name -eq 'N6') { Write-Host 'B now broadcasts an unregistered SSID (GeckoOther). Join that SSID to check #6.' -ForegroundColor Cyan }
Write-Host "Router B is in $Name." -ForegroundColor Green
