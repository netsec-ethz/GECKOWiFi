<#
.SYNOPSIS
  Windows Defender Firewall rules for the enterprise demo.
  Run once, as administrator. Re-running replaces the rules.

.DESCRIPTION
  Inbound from the ICS subnet only (192.168.137.0/24), like the existing
  "GeoPKI 1234" rule:
    UDP 1812, 1814, 1816, 1818  RADIUS (legit, attacker B1, attacker B2, attacker B3 EAP-GTC),
                               FreeRADIUS in WSL (mirrored networking).
  Realm records come from the map server (TCP 1234, rule "GeoPKI 1234").
  Remove with: Get-NetFirewallRule -DisplayName 'GECKO eduroam*' | Remove-NetFirewallRule
#>
$ErrorActionPreference = 'Stop'
Get-NetFirewallRule -DisplayName 'GECKO eduroam*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName 'GECKO eduroam RADIUS relay' -Direction Inbound -Action Allow `
  -Protocol UDP -LocalPort 1812,1814,1816,1818 -RemoteAddress 192.168.137.0/24 -Profile Any | Out-Null
Get-NetFirewallRule -DisplayName 'GECKO eduroam*' | Format-Table DisplayName, Enabled, Direction, Action
