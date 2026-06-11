<#
.SYNOPSIS
  Devexana read-only network discovery — standalone, for a domain-joined Windows machine.

.DESCRIPTION
  Mirrors the Devexana onboarding "discovery" step with ZERO install and a STRICT
  read-only, non-destructive posture. It discovers systems only by AUTHORIZED
  ENUMERATION plus passive OS state — never by scanning:

    1. Self-locate   DNS SRV lookups (_ldap._tcp.dc._msdcs.<domain> ...) to find the
                     domain controllers / global catalog. The same query every domain
                     client makes. Name resolution, NOT a probe.
    2. AD inventory  Read computer objects from Active Directory over LDAP
                     ([adsisearcher], read-only, in your current user context). This is
                     the authorized inventory the real product reads.
    3. DHCP (opt.)   List DHCP servers authorized in AD (read-only), if RSAT is present.
    4. Neighbors     The OS ARP/neighbor cache (Get-NetNeighbor) — passive, no packets.

  It NEVER port-scans, ping-sweeps, probes, connects to a discovered host, or writes
  anything anywhere. Every system found is recorded as 'pending' for your approval.
  Every step is logged with a microsecond UTC timestamp; -LogPath also writes JSON.

.PARAMETER MaxComputers  Cap on AD computer objects to read (default 1000).
.PARAMETER LogPath       Optional path to write the full structured log as JSON.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Invoke-DevexanaDiscovery.ps1
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Invoke-DevexanaDiscovery.ps1 -LogPath .\discovery-log.json
#>
[CmdletBinding()]
param(
  [int]$MaxComputers = 1000,
  [string]$LogPath
)

$ErrorActionPreference = 'Continue'
$script:seq = 0
$script:log = New-Object System.Collections.Generic.List[object]
$script:findings = New-Object System.Collections.Generic.List[object]

function Write-Step {
  param(
    [string]$Phase,
    [string]$Message,
    [ValidateSet('info','warn','error')][string]$Level = 'info',
    [string]$Source,
    [string]$DiscHost,
    [hashtable]$Detail
  )
  $ts = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.ffffffZ')
  $row = [pscustomobject][ordered]@{
    seq = $script:seq; at = $ts; phase = $Phase; level = $Level
    source = $Source; host = $DiscHost; message = $Message; detail = $Detail
  }
  $script:seq++
  $script:log.Add($row)
  $color = @{ info = 'Gray'; warn = 'Yellow'; error = 'Red' }[$Level]
  $extra = ''
  if ($Source)   { $extra += " [$Source]" }
  if ($DiscHost) { $extra += " $DiscHost" }
  Write-Host ("  {0,3} {1} {2,-13}{3}: {4}" -f $row.seq, $ts.Substring(11,15), $Phase, $extra, $Message) -ForegroundColor $color
}

Write-Host ""
Write-Host "Devexana read-only discovery — authorized enumeration only; no probing, no writes." -ForegroundColor Cyan
Write-Host ""

Write-Step -Phase 'run_start' -Message "discovery started on $env:COMPUTERNAME as $env:USERDOMAIN\$env:USERNAME (read-only, non-destructive)"

# ---- 1. self-locate: find the AD domain + its controllers via DNS SRV --------
$domain = $env:USERDNSDOMAIN
if (-not $domain) { try { $domain = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).Domain } catch {} }

if (-not $domain -or $domain -eq 'WORKGROUP') {
  Write-Step -Phase 'lan_detect' -Level 'warn' -Message "this machine is not on an AD domain (domain='$domain') — no DCs to locate"
} else {
  Write-Step -Phase 'lan_detect' -Message "AD domain: $domain (logon server $env:LOGONSERVER)" -Detail @{ domain = $domain; logonserver = "$env:LOGONSERVER" }
  $srvRecords = @(
    @{ name = "_ldap._tcp.dc._msdcs.$domain"; label = 'Domain controller (LDAP)' },
    @{ name = "_gc._tcp.$domain";             label = 'Global catalog' },
    @{ name = "_kerberos._tcp.$domain";       label = 'Kerberos KDC' }
  )
  foreach ($s in $srvRecords) {
    Write-Step -Phase 'source_query' -Source 'dns' -Message "DNS SRV lookup $($s.name) (name resolution — not a probe)"
    try {
      $recs = Resolve-DnsName -Name $s.name -Type SRV -ErrorAction Stop | Where-Object { $_.Type -eq 'SRV' }
      foreach ($r in $recs) {
        Write-Step -Phase 'system_found' -Source 'dns' -DiscHost $r.NameTarget `
          -Message ("located {0} at {1}:{2}" -f $s.label, $r.NameTarget, $r.Port) `
          -Detail @{ label = $s.label; port = $r.Port; priority = $r.Priority; weight = $r.Weight }
      }
    } catch {
      Write-Step -Phase 'error' -Source 'dns' -Level 'warn' -Message "SRV lookup $($s.name) returned nothing: $($_.Exception.Message)"
    }
  }
}

# ---- 2. authorized AD inventory: read computer objects (LDAP, read-only) -----
if ($domain -and $domain -ne 'WORKGROUP') {
  Write-Step -Phase 'source_query' -Source 'active_directory' -Message "reading AD computer objects over LDAP (read-only; your user context)"
  try {
    $searcher = [adsisearcher]'(objectCategory=computer)'
    $searcher.PageSize = 200
    $searcher.SizeLimit = $MaxComputers
    foreach ($p in 'name','dNSHostName','operatingSystem','operatingSystemVersion') { [void]$searcher.PropertiesToLoad.Add($p) }
    $count = 0
    foreach ($res in $searcher.FindAll()) {
      $props  = $res.Properties
      $name   = [string]$props['name']
      $dns    = [string]$props['dnshostname']
      $os     = [string]$props['operatingsystem']
      $hostId = if ($dns) { $dns } else { $name }
      $script:findings.Add([pscustomobject]@{ host = $hostId; name = $name; os = $os; source = 'active_directory'; status = 'pending' })
      Write-Step -Phase 'system_found' -Source 'active_directory' -DiscHost $hostId `
        -Message ("AD computer: {0}{1}" -f $name, $(if ($os) { " — $os" } else { "" })) `
        -Detail @{ os = $os; dnsHostName = $dns }
      $count++
    }
    Write-Step -Phase 'source_query' -Source 'active_directory' -Message "AD computer enumeration complete: $count object(s) (cap $MaxComputers)" -Detail @{ count = $count }
  } catch {
    Write-Step -Phase 'error' -Source 'active_directory' -Level 'error' -Message "AD read failed: $($_.Exception.Message)"
  }
}

# ---- 3. DHCP servers authorized in AD (read-only; needs RSAT DHCP module) ----
try {
  if (Get-Command Get-DhcpServerInDC -ErrorAction SilentlyContinue) {
    Write-Step -Phase 'source_query' -Source 'dhcp' -Message "reading DHCP servers authorized in AD (read-only)"
    foreach ($d in Get-DhcpServerInDC) {
      Write-Step -Phase 'system_found' -Source 'dhcp' -DiscHost $d.DnsName `
        -Message ("authorized DHCP server: {0} ({1})" -f $d.DnsName, $d.IPAddress) -Detail @{ ip = "$($d.IPAddress)" }
    }
  } else {
    Write-Step -Phase 'source_query' -Source 'dhcp' -Message "DHCP-in-AD read skipped (RSAT DHCP module not installed)"
  }
} catch {
  Write-Step -Phase 'error' -Source 'dhcp' -Level 'warn' -Message "DHCP-in-AD read unavailable: $($_.Exception.Message)"
}

# ---- 4. passive neighbor / ARP cache (kernel state; no packets) --------------
Write-Step -Phase 'source_query' -Source 'neighbor' -Message "reading the OS neighbor/ARP cache (passive; no packets sent)"
try {
  $nb = Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop |
        Where-Object { $_.State -notin 'Unreachable','Incomplete','Permanent' -and
                       $_.LinkLayerAddress -and
                       $_.IPAddress -notmatch '^(169\.254|224\.|239\.|255\.|127\.)' -and
                       $_.IPAddress -notlike '*.255' }
  foreach ($n in $nb) {
    $script:findings.Add([pscustomobject]@{ host = $n.IPAddress; name = $null; os = $null; source = 'neighbor'; status = 'pending' })
    Write-Step -Phase 'system_found' -Source 'neighbor' -DiscHost $n.IPAddress `
      -Message ("neighbor {0} (mac {1})" -f $n.IPAddress, $n.LinkLayerAddress) -Detail @{ mac = "$($n.LinkLayerAddress)" }
  }
} catch {
  Write-Step -Phase 'error' -Source 'neighbor' -Level 'warn' -Message "Get-NetNeighbor unavailable: $($_.Exception.Message)"
}

# ---- summary -----------------------------------------------------------------
$bySource = $script:findings | Group-Object source | ForEach-Object { "$($_.Name): $($_.Count)" }
Write-Step -Phase 'summary' -Message ("discovery complete — {0} system(s) found, ALL pending (nothing connected to or read): {1}" -f $script:findings.Count, ($bySource -join ', ')) -Detail @{ total = $script:findings.Count }
Write-Step -Phase 'run_end' -Message 'discovery run complete'

Write-Host ""
Write-Host "FINDINGS (pending your approval — nothing was connected to or read):" -ForegroundColor Cyan
$script:findings | Sort-Object source, host | Format-Table host, source, os -AutoSize

if ($LogPath) {
  $script:log | ConvertTo-Json -Depth 6 | Set-Content -Path $LogPath -Encoding UTF8
  Write-Host ("Detailed timestamped log written to {0} ({1} events)" -f $LogPath, $script:log.Count) -ForegroundColor Green
}
