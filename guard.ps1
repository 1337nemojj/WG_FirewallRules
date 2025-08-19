<#
  WG-Enforce-Site (Windows Firewall) - ASCII UI
  Enforce: target sites are reachable ONLY via the WireGuard interface.

  Features:
    - Multiple domains (array), per-domain firewall groups
    - Interactive menu (run once / watch / scheduler / uninstall)
    - Auto-migrate old config (WGInterfaceAlias -> WGInterface; Domain -> Domains[])
    - Domain sanitization (strip http(s):// and paths)
    - Robust DNS resolve (system DNS, 1.1.1.1, 8.8.8.8, 9.9.9.9, .NET fallback)
    - ASCII-only tables (no Unicode)

  NOTE: Run PowerShell as Administrator.
#>

[CmdletBinding()]
param()

# -------------------- Constants --------------------
$AppName   = "WG-Enforce-Site"
$ConfigDir = "C:\scripts"
$Config    = Join-Path $ConfigDir "$AppName.config.json"

# -------------------- UI helpers -------------------
function Log-Info ($m){ Write-Host "[i] $m" -ForegroundColor Cyan }
function Log-Ok   ($m){ Write-Host "[+] $m" -ForegroundColor Green }
function Log-Warn ($m){ Write-Host "[!] $m" -ForegroundColor Yellow }
function Log-Err  ($m){ Write-Host "[x] $m" -ForegroundColor Red }

function Banner($t){
  $line = ('-' * ($t.Length + 2))
  Write-Host ""
  Write-Host "+$line+"
  Write-Host "| $t |"
  Write-Host "+$line+"
}

function Section($t){
  Write-Host ""
  Write-Host $t -ForegroundColor Gray
  Write-Host ("-" * ($t.Length)) -ForegroundColor DarkGray
}

function Pause(){ Write-Host ""; Read-Host "Press Enter to continue" | Out-Null }

# ASCII table renderer
# ASCII table renderer (fixed: no Align/$align collision)
function Render-Table {
  param(
    [Parameter(Mandatory=$true)][object[]]$Rows,
    [Parameter(Mandatory=$true)][string[]]$Headers,
    [string[]]$Keys = $null,
    [hashtable]$Align = $null,   # e.g. @{ ColName = 'right' }
    [int]$MaxWidth = 120
  )
  if (-not $Rows -or $Rows.Count -eq 0) {
    Write-Host "(no data)" -ForegroundColor DarkGray
    return
  }
  if (-not $Keys) { $Keys = $Headers }
  if (-not $Align) { $Align = @{} }

  # compute column widths
  $widths = @{}
  for ($i=0; $i -lt $Headers.Count; $i++) {
    $h = $Headers[$i]
    $widths[$h] = [Math]::Max(3, $h.Length)
  }
  foreach ($row in $Rows) {
    for ($i=0; $i -lt $Keys.Count; $i++) {
      $k = $Keys[$i]; $h = $Headers[$i]
      $v = ""
      if ($row -is [hashtable]) { $v = [string]$row[$k] } else { $v = [string]($row.$k) }
      if ($v.Length -gt $widths[$h]) { $widths[$h] = $v.Length }
    }
  }

  # clamp total width
  $sum = 0; foreach($h in $Headers){ $sum += $widths[$h] + 2 }
  if ($sum -gt $MaxWidth) {
    $scale = $MaxWidth / [double]$sum
    foreach($h in $Headers){ $widths[$h] = [Math]::Max(6, [int]([double]$widths[$h] * $scale)) }
  }

  $sepTop = "+" + (($Headers | ForEach-Object { "-" * ($widths[$_] + 2) }) -join "+") + "+"
  $sepMid = $sepTop
  $sepBot = $sepTop

  Write-Host $sepTop
  # header
  $hcells = @()
  foreach ($h in $Headers) { $hcells += (" " + $h.PadRight($widths[$h]) + " ") }
  Write-Host ("|" + ($hcells -join "|") + "|")
  Write-Host $sepMid

  # rows
  foreach ($row in $Rows) {
    $cells = @()
    for ($i=0; $i -lt $Keys.Count; $i++) {
      $k = $Keys[$i]; $h = $Headers[$i]
      $val = ""
      if ($row -is [hashtable]) { $val = [string]$row[$k] } else { $val = [string]($row.$k) }
      if ($val.Length -gt $widths[$h]) { $val = $val.Substring(0, [Math]::Max(0,$widths[$h]-1)) + "." }
      $cellAlign = if ($Align.ContainsKey($h)) { $Align[$h] } else { 'left' }   # <— renamed
      if ($cellAlign -eq 'right') {
        $cells += (" " + $val.PadLeft($widths[$h]) + " ")
      } elseif ($cellAlign -eq 'center') {
        $pad = $widths[$h] - $val.Length
        $left = [int][Math]::Floor($pad/2); $right = $pad - $left
        $cells += (" " + (" " * $left) + $val + (" " * $right) + " ")
      } else {
        $cells += (" " + $val.PadRight($widths[$h]) + " ")
      }
    }
    Write-Host ("|" + ($cells -join "|") + "|")
  }
  Write-Host $sepBot
}


# ---------------- Admin requirement ----------------
$IsAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).
  IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin) { Log-Err "Run PowerShell as Administrator."; Pause; exit 1 }

# ----------------- Config helpers ------------------
function Load-Config {
  $cfg = [pscustomobject]@{
    Domains         = @("example.com")
    WGInterface     = "WireGuard Tunnel"
    IntervalMinutes = 5
  }
  if (Test-Path $Config) {
    try {
      $raw = Get-Content $Config -Raw | ConvertFrom-Json
      # migrate old keys
      if ($raw.PSObject.Properties['WGInterfaceAlias']) {
        if (-not $raw.PSObject.Properties['WGInterface']) {
          $raw | Add-Member -NotePropertyName WGInterface -NotePropertyValue $raw.WGInterfaceAlias -Force
        }
        $raw.PSObject.Properties.Remove('WGInterfaceAlias') | Out-Null
      }
      if ($raw.PSObject.Properties['Domain'] -and -not $raw.PSObject.Properties['Domains']) {
        $d = $raw.Domain
        if ($d) { $raw | Add-Member -NotePropertyName Domains -NotePropertyValue @($d) -Force }
        $raw.PSObject.Properties.Remove('Domain') | Out-Null
      }
      if (-not $raw.PSObject.Properties['Domains'])         { $raw | Add-Member Domains @("example.com") }
      if (-not $raw.PSObject.Properties['WGInterface'])     { $raw | Add-Member WGInterface "WireGuard Tunnel" }
      if (-not $raw.PSObject.Properties['IntervalMinutes']) { $raw | Add-Member IntervalMinutes 5 }
      if ($raw.Domains -is [string]) { $raw.Domains = @($raw.Domains) }
      $raw.Domains = @($raw.Domains | Where-Object { $_ -and $_.Trim() -ne "" })
      return $raw
    } catch { Log-Warn "Config load failed, using defaults." }
  }
  return $cfg
}

function Save-Config($cfg){
  if (-not (Test-Path $ConfigDir)) { New-Item -ItemType Directory -Path $ConfigDir -Force | Out-Null }
  $cfg | ConvertTo-Json | Set-Content -Path $Config -Encoding UTF8
}

# ----------------- Network helpers -----------------
function Sanitize-Domain([string]$d){
  if (-not $d) { return $d }
  $d = $d.Trim()
  $d = $d -replace '^(?i)https?://',''
  $d = $d.Split('/')[0]
  return $d
}

function Sanitize-DomainList([object]$list){
  $out = New-Object System.Collections.Generic.List[string]
  foreach($x in $list){
    if ($x){
      $sx = Sanitize-Domain ([string]$x)
      if ($sx -and $sx.Trim() -ne "") { $out.Add($sx) }
    }
  }
  return ($out | Select-Object -Unique)
}

function WG-State($iface){
  $n = Get-NetAdapter -Name $iface -ErrorAction SilentlyContinue
  if (-not $n) { return "NOT FOUND" }
  if ($n.Status -eq 'Up') { "UP" } else { "DOWN" }
}

function Active-NonWG($wg){
  $adapters = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' } | Select-Object -ExpandProperty Name
  if (-not $adapters) { @() } else { $adapters | Where-Object { $_ -ne $wg } | Sort-Object -Unique }
}

function Resolve-IPs([string]$domain){
  $domain = Sanitize-Domain $domain
  $all = [System.Collections.Generic.List[string]]::new()
  $used = @()
  $resolvers = @($null, "1.1.1.1", "8.8.8.8", "9.9.9.9")  # $null -> system DNS
  foreach ($r in $resolvers) {
    try {
      $recs = if ($r) { Resolve-DnsName -Name $domain -Type A,AAAA -Server $r -ErrorAction Stop }
              else    { Resolve-DnsName -Name $domain -Type A,AAAA -ErrorAction Stop }
      $ips = $recs | Where-Object IPAddress | Select-Object -ExpandProperty IPAddress -Unique
      if ($ips) {
        $used += $(if ($r) { $r } else { "system" })
        foreach ($ip in $ips) { $all.Add($ip) }
      }
    } catch { }
  }
  if ($all.Count -eq 0) {
    try {
      $hosts = [System.Net.Dns]::GetHostAddresses($domain) | ForEach-Object { $_.ToString() } | Select-Object -Unique
      foreach ($ip in $hosts) { $all.Add($ip) }
      if ($hosts) { $used += ".NET" }
    } catch { }
  }
  [pscustomobject]@{ Domain=$domain; IPs=($all|Select-Object -Unique); Resolvers=($used|Select-Object -Unique) }
}

# --------------- Firewall helpers ------------------
function Group-Name($domain){ "$AppName [$domain]" }
function Remove-Group($group){ Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Remove-NetFirewallRule }

function Ensure-BlockRules($group, [string[]]$IPs, [string[]]$Ifaces){
  foreach($ip in $IPs){
    foreach($iface in $Ifaces){
      New-NetFirewallRule -DisplayName "$group :: BLOCK $ip on $iface" `
        -Group $group -Direction Outbound -Action Block -Enabled True -Profile Any `
        -RemoteAddress $ip -InterfaceAlias $iface -PolicyStore PersistentStore -ErrorAction Stop | Out-Null
    }
  }
}

# --------------------- Rendering --------------------
function Render-Overview($cfg, $domainResults, $blockIfaces){
  Section "Overview"
  $rows = @()
  foreach($res in $domainResults){
    $group = Group-Name $res.Domain
    $ruleCount = (Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Measure-Object).Count
    $rows += [pscustomobject]@{
      Domain    = $res.Domain
      Status    = if($res.IPs.Count -gt 0){"RESOLVED"}else{"NO DNS"}
      IPs       = $res.IPs.Count
      Rules     = $ruleCount
      BlockedOn = if($blockIfaces){ ($blockIfaces -join ", ") } else { "-" }
    }
  }
  Render-Table -Rows $rows -Headers @("Domain","Status","IPs","Rules","BlockedOn") -Align @{ "IPs"="right"; "Rules"="right" }
}

function Render-DomainDetails($cfg, $res, $blockIfaces){
  Section ("Domain: " + $res.Domain)

  # WG state
  Render-Table -Rows @([pscustomobject]@{ Interface=$cfg.WGInterface; State=(WG-State $cfg.WGInterface) }) `
    -Headers @("Interface","State") -Keys @("Interface","State")

  # Resolved IPs
  if ($res.IPs.Count -gt 0) {
    Render-Table -Rows ($res.IPs | ForEach-Object { [pscustomobject]@{ IP=$_ } }) `
      -Headers @("Resolved IPs") -Keys @("IP")
  } else {
    Render-Table -Rows @([pscustomobject]@{ Info="No IPs resolved" }) -Headers @("Info") -Keys @("Info")
  }

  # Interfaces blocked
  if ($blockIfaces.Count -gt 0) {
    Render-Table -Rows ($blockIfaces | ForEach-Object { [pscustomobject]@{ Interface=$_ } }) `
      -Headers @("Blocked on interfaces") -Keys @("Interface")
  } else {
    Render-Table -Rows @([pscustomobject]@{ Info="No non-WG interfaces up" }) -Headers @("Info") -Keys @("Info")
  }

  # Rules summary
  $group = Group-Name $res.Domain
  $rules = Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue
  if ($rules) {
    $rows = foreach($r in $rules){
      $f = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $r
      $i = Get-NetFirewallInterfaceFilter -AssociatedNetFirewallRule $r
      [pscustomobject]@{
        Rule     = $r.DisplayName
        RemoteIP = ($f.RemoteAddress -join ',')
        IFace    = ($i.InterfaceAlias -join ',')
        Action   = $r.Action
        Enabled  = $r.Enabled
      }
    }
    Render-Table -Rows $rows -Headers @("Rule","RemoteIP","IFace","Action","Enabled") `
      -Keys @("Rule","RemoteIP","IFace","Action","Enabled")
  } else {
    Render-Table -Rows @([pscustomobject]@{ Info="No rules in this group" }) -Headers @("Info") -Keys @("Info")
  }
}


# ---------------------- Actions ---------------------
function Action-RunOnce($cfg){
  $cfg.Domains = Sanitize-DomainList $cfg.Domains; Save-Config $cfg
  $blockIfaces = Active-NonWG $cfg.WGInterface
  $results = @()
  foreach($dom in $cfg.Domains){
    $res = Resolve-IPs $dom; $results += $res
    $group = Group-Name $res.Domain

    if ($res.IPs.Count -eq 0) {
      Log-Err "Cannot resolve '$($res.Domain)'. Skipping."
      continue
    }

    Remove-Group $group
    if ($blockIfaces.Count -gt 0) {
      try { Ensure-BlockRules $group $res.IPs $blockIfaces; Log-Ok "Rules updated for '$($res.Domain)'." }
      catch { Log-Err "Failed to create rules for '$($res.Domain)': $($_.Exception.Message)" }
    } else {
      Log-Warn "No non-WG interfaces up -> nothing to block for '$($res.Domain)'."
    }
  }

  Banner "Policy status"
  Render-Overview $cfg $results $blockIfaces
  foreach($res in $results){ Render-DomainDetails $cfg $res $blockIfaces }
}

function Action-Watch($cfg){
  Banner ("Watch mode: every " + $cfg.IntervalMinutes + " minute(s)")
  while ($true) {
    try { Action-RunOnce $cfg } catch { Log-Err $_ }
    Start-Sleep -Seconds ([Math]::Max(1, $cfg.IntervalMinutes) * 60)
  }
}

function Action-InstallTask($cfg){
  $taskName  = "$AppName [ALL]"
  $script    = $MyInvocation.MyCommand.Path
  $args      = "-NoProfile -ExecutionPolicy Bypass -File `"$script`" --runonce"
  $triggers  = @(
    (New-ScheduledTaskTrigger -AtLogOn),
    (New-ScheduledTaskTrigger -Once (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes $cfg.IntervalMinutes) -RepetitionDuration ([TimeSpan]::MaxValue))
  )
  $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -RunLevel Highest
  $action    = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $args
  try {
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
    Register-ScheduledTask -TaskName $taskName -Trigger $triggers -Action $action -Principal $principal | Out-Null
    Log-Ok "Scheduled task created: $taskName (every $($cfg.IntervalMinutes) min)."
  } catch { Log-Err "Failed to create task: $($_.Exception.Message)" }
}

function Action-Uninstall($cfg){
  $prefix  = "WG-Enforce-Site"
  $cfgPath = "C:\scripts\WG-Enforce-Site.config.json"
  Write-Host ""
  Write-Host "[i] Disabling rules…" -ForegroundColor Cyan
  Get-NetFirewallRule -All |
    Where-Object { $_.Group -like "$prefix*" -or $_.DisplayName -like "$prefix*" } |
    Set-NetFirewallRule -Enabled False -ErrorAction SilentlyContinue

  Write-Host "[i] Removing rules by group…" -ForegroundColor Cyan
  $groups = Get-NetFirewallRule -All |
    Where-Object { $_.Group -like "$prefix*" } |
    Select-Object -ExpandProperty Group -Unique
  foreach($g in $groups){
    Write-Host "  - $g"
    Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
  }

  Write-Host "[i] Removing rules by DisplayName (fallback)…" -ForegroundColor Cyan
  Get-NetFirewallRule -All |
    Where-Object { $_.DisplayName -like "$prefix*" } |
    Remove-NetFirewallRule -ErrorAction SilentlyContinue

  Write-Host "[i] Removing scheduled tasks…" -ForegroundColor Cyan
  Get-ScheduledTask -ErrorAction SilentlyContinue |
    Where-Object { $_.TaskName -like "$prefix*" } |
    Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue

  Write-Host "[+] Uninstalled." -ForegroundColor Green
}


# Scheduler one-shot
if ($args -contains "--runonce") { $cfg = Load-Config; Action-RunOnce $cfg; exit 0 }

# ------------------- Interaction --------------------
function Pick-Interface($preset){
  $adapters = Get-NetAdapter -ErrorAction SilentlyContinue | Sort-Object Name
  if (-not $adapters){ Log-Err "No network adapters found"; return $preset }
  Section "Available interfaces"
  Render-Table -Rows ($adapters | ForEach-Object { [pscustomobject]@{ Name=$_.Name; Status=$_.Status } }) -Headers @("Name","Status")
  $displayPreset = if([string]::IsNullOrWhiteSpace($preset)){"(none)"} else {$preset}
  $sel = Read-Host "Enter exact WG interface name (Enter to keep '$displayPreset')"
  if ([string]::IsNullOrWhiteSpace($sel)) { return $preset } else { return $sel }
}

function Configure($cfg){
  Banner "Configuration"
  $d = Read-Host "Domains (comma separated). Enter for current: $($cfg.Domains -join ', ')"
  if (-not [string]::IsNullOrWhiteSpace($d)){ $cfg.Domains = Sanitize-DomainList ($d -split ',') }
  $cfg.WGInterface = Pick-Interface $cfg.WGInterface
  $int = Read-Host "Interval minutes (Enter for $($cfg.IntervalMinutes))"
  if ($int -as [int]){ $cfg.IntervalMinutes = [int]$int }
  Save-Config $cfg
  Log-Ok "Saved."
  Pause
}

function Show-Status($cfg){
  $blockIfaces = Active-NonWG $cfg.WGInterface
  $results = foreach($dom in (Sanitize-DomainList $cfg.Domains)){ Resolve-IPs $dom }
  Banner "Current status"
  Render-Overview $cfg $results $blockIfaces
  foreach($res in $results){ Render-DomainDetails $cfg $res $blockIfaces }
  Pause
}

function Main-Menu {
  $cfg = Load-Config
  while ($true) {
    Clear-Host
    Banner "$AppName - site access only via WireGuard"
    Section "Current config"
    Render-Table -Rows @([pscustomobject]@{
      WGInterface = $cfg.WGInterface
      Domains     = ($cfg.Domains -join ", ")
      Interval    = "$($cfg.IntervalMinutes) min"
      Config      = $Config
    }) -Headers @("WGInterface","Domains","Interval","Config")
    Write-Host ""
    Write-Host "1) Run once (update firewall now)"
    Write-Host "2) Watch mode (update every N minutes)"
    Write-Host "3) Install scheduled task"
    Write-Host "4) Uninstall (remove rules & task)"
    Write-Host "5) Edit settings"
    Write-Host "6) Show status"
    Write-Host "0) Exit"
    $choice = Read-Host "Select action"
    switch ($choice) {
      '1' { Action-RunOnce $cfg; Pause }
      '2' { Action-Watch  $cfg }
      '3' { Action-InstallTask $cfg; Pause }
      '4' { Action-Uninstall $cfg; Pause }
      '5' { Configure $cfg; $cfg = Load-Config }
      '6' { Show-Status $cfg }
      '0' { break }
      default { Log-Warn "Unknown choice"; Pause }
    }
  }
}

try { Main-Menu } catch { Log-Err $_; Pause }
