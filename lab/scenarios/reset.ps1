<#
.SYNOPSIS
  Returns router B to the plain evil-twin baseline after a scenario: DNS points
  login.airport-wipkingen.com at the attacker, the openNDS portal host is that
  name, no S7 map block, and the SSID is Wipkingen Airport Free.
  Same as .\scenario.ps1 baseline (see scenarios.json).
#>
[CmdletBinding()]
param([string]$RouterB = 'mango-b')

$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot 'scenario.ps1') -Name baseline -RouterB $RouterB
