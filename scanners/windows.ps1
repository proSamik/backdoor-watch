# backdoor-watch Windows scanner. Read-only. PowerShell 5.1+.
#   SEVERITY|key|message      SEVERITY = EXTERNAL | LAN | LOCAL
#   CTX|section|text
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$WindowH = if ($env:BW_WINDOW_HOURS) { [int]$env:BW_WINDOW_HOURS } else { 6 }
function F($sev, $key, $msg) { Write-Output ("{0}|{1}|{2}" -f $sev, $key, ($msg -replace '[\r\n|]', ' ')) }
function C($sec, $msg) { Write-Output ("CTX|{0}|{1}" -f $sec, ($msg -replace '[\r\n|]', ' ')) }
function IsPrivate([string]$ip) {
  if (-not $ip -or $ip -in @('0.0.0.0', '::', '*')) { return $true }
  $ip = $ip -replace '^::ffff:', ''
  return ($ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|22[4-9]\.|23\d\.|::1$|fe80|fd|fc)')
}
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { C note "Not running as Administrator: Defender exclusions and some services are not visible." }
$procs = @{}; Get-Process | ForEach-Object { $procs[[int]$_.Id] = $_ }
function PName($procId) { if ($procs.ContainsKey([int]$procId)) { $procs[[int]$procId].ProcessName } else { "pid:$procId" } }
$estab = @(Get-NetTCPConnection -State Established)
function ExtConns($procIds) {
  ($estab | Where-Object { $procIds -contains $_.OwningProcess -and -not (IsPrivate $_.RemoteAddress) } | Select-Object -ExpandProperty RemoteAddress -Unique | Select-Object -First 8) -join ' '
}

$publicIp = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { -not (IsPrivate $_.IPAddress) } | Select-Object -First 1 -ExpandProperty IPAddress
if ($publicIp) { C note "This host has a public IP ($publicIp): open ports are reachable from the internet unless the firewall blocks them." }

# ================================================================ listening ports
$listen = @(Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -notmatch '^(127\.|::1)' })
$lports = $listen | Select-Object -ExpandProperty LocalPort -Unique
$names = @{ 22 = 'SSH'; 23 = 'Telnet'; 135 = 'RPC'; 139 = 'NetBIOS'; 445 = 'SMB file sharing'; 3389 = 'Remote Desktop'; 5985 = 'WinRM (remote PowerShell)'; 5986 = 'WinRM HTTPS'; 5900 = 'VNC'; 3306 = 'MySQL'; 1433 = 'SQL Server' }
$seen = @{}
foreach ($l in $listen) {
  $n = PName $l.OwningProcess; $p = [int]$l.LocalPort; $k = "listen:${n}:$p"
  if ($seen[$k] -or $p -ge 49152) { continue }; $seen[$k] = 1
  $d = if ($names[$p]) { " [$($names[$p])]" } else { "" }
  if ($publicIp) { F EXTERNAL $k "Port $p open on a PUBLIC host: $n$d" } else { F LAN $k "Accepts connections on port $p from the network: $n$d" }
}

# ================================================================ inbound from internet
foreach ($e in $estab) {
  if ($lports -contains $e.LocalPort -and -not (IsPrivate $e.RemoteAddress)) {
    $n = PName $e.OwningProcess
    F EXTERNAL "inbound:${n}:$($e.LocalPort)" "Inbound connection FROM internet $($e.RemoteAddress) to port $($e.LocalPort) ($n)"
  }
}

# ================================================================ built-in remote access
$ts = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server'
if ($ts -and $ts.fDenyTSConnections -eq 0) {
  $nla = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication
  $sev = if ($publicIp) { 'EXTERNAL' } else { 'LAN' }
  F $sev "rdp" ("Remote Desktop is ENABLED" + $(if ($nla -eq 0) { " without Network Level Authentication" } else { "" }))
}
$ra = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Remote Assistance'
if ($ra -and $ra.fAllowToGetHelp -eq 1) { F LAN "remote-assistance" "Remote Assistance invitations are allowed" }
foreach ($svc in @(@('WinRM', 'WinRM remote management'), @('sshd', 'OpenSSH server'), @('TermService', 'Remote Desktop service'), @('RemoteRegistry', 'Remote Registry'), @('TlntSvr', 'Telnet server'))) {
  $s = Get-Service $svc[0]
  if ($s -and $s.Status -eq 'Running' -and $svc[0] -ne 'TermService') { F LAN "svc:$($svc[0])" "$($svc[1]) service is running" }
}
Get-SmbShare | Where-Object { $_.Name -notmatch '\$$' } | ForEach-Object { F LAN "share:$($_.Name)" "Shared folder on the network: $($_.Name) -> $($_.Path)" }
foreach ($kf in @("$env:USERPROFILE\.ssh\authorized_keys", "$env:ProgramData\ssh\administrators_authorized_keys")) {
  if (Test-Path $kf) { Get-Content $kf | Where-Object { $_ -match '\S' -and $_ -notmatch '^#' } | ForEach-Object { $c = ($_ -split '\s+')[-1]; F LAN "sshkey:${kf}:$c" "SSH key can log in ($kf): $c" } }
}

# ================================================================ remote-control / tunnel tools
$rat = 'TeamViewer|AnyDesk|RustDesk|Splashtop|LogMeIn|ScreenConnect|ConnectWise|GoToMyPC|RemotePC|remoting_host|ngrok|cloudflared|tailscaled|tailscale-ipn|zerotier|frpc|chisel|bore|localtonet|playit|parsecd|NoMachine|nxserver|tvnserver|winvnc|vncserver|AteraAgent|SimpleHelp|Supremo|meshagent|DWAgent|ammyy|radmin|netsupport|client32'
$byName = Get-Process | Where-Object { $_.ProcessName -match $rat } | Group-Object ProcessName
foreach ($g in $byName) {
  $ext = ExtConns ($g.Group | ForEach-Object { $_.Id })
  F EXTERNAL "tool:$($g.Name)" ("Remote-access/tunnel tool running: $($g.Name)" + $(if ($ext) { ", connected to: $ext" } else { "" }) + " path: $($g.Group[0].Path)")
}
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'ssh(\.exe)?\s.*-R\s?\d|ncat.*-l|nc(\.exe)?\s.*-l|-e cmd|powershell.*(Net\.Sockets\.TCPClient|DownloadString|IEX\s*\(|-enc\s)' } | ForEach-Object {
  F EXTERNAL "revtunnel:$($_.Name):$($_.ProcessId)" "Suspicious remote shell / download command: $($_.Name) $($_.CommandLine.Substring(0, [Math]::Min(160, $_.CommandLine.Length)))"
}

# ================================================================ camera / microphone (Windows privacy usage log)
$since = (Get-Date).AddHours(-$WindowH).ToFileTime()
foreach ($cap in @(@('webcam', 'CAMERA'), @('microphone', 'MICROPHONE'))) {
  $roots = @("HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\$($cap[0])")
  $keys = @()
  foreach ($r in $roots) { $keys += Get-ChildItem $r; $keys += Get-ChildItem "$r\NonPackaged" }
  foreach ($k in $keys) {
    $p = Get-ItemProperty $k.PSPath
    if ($null -eq $p.LastUsedTimeStart) { continue }
    $start = [int64]$p.LastUsedTimeStart; $stop = [int64]$p.LastUsedTimeStop
    $live = ($stop -eq 0 -and $start -gt 0)
    if (-not $live -and $stop -lt $since) { continue }
    $app = ($k.PSChildName -replace '#', '\'); $exe = [IO.Path]::GetFileNameWithoutExtension($app)
    $pids = Get-Process -Name $exe | ForEach-Object { $_.Id }
    $ext = if ($pids) { ExtConns $pids } else { '' }
    $when = if ($live) { 'IN USE NOW' } else { 'used at ' + [DateTime]::FromFileTime($start).ToString('yyyy-MM-dd HH:mm') }
    if ($live -and $ext) { F EXTERNAL "live:$($cap[1]):$app" "LIVE NOW: $($cap[1]) in use by $app while connected to the internet: $ext" }
    elseif ($ext) { F EXTERNAL "sensor:$($cap[1]):$app" "$($cap[1]) $when by $app, which is connected to the internet: $ext" }
    elseif ($live) { F EXTERNAL "live:$($cap[1]):$app" "LIVE NOW: $($cap[1]) in use by $app" }
    else { F LOCAL "sensor:$($cap[1]):$app" "$($cap[1]) $when by $app" }
  }
}

# ================================================================ proxy / remote management
$ie = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
if ($ie.ProxyEnable -eq 1) { F EXTERNAL "proxy:$($ie.ProxyServer)" "System proxy enabled: $($ie.ProxyServer)" }
if ($ie.AutoConfigURL) { F EXTERNAL "pac:$($ie.AutoConfigURL)" "Proxy auto-config script: $($ie.AutoConfigURL)" }
$wh = (netsh winhttp show proxy) -join ' '; if ($wh -match 'Proxy Server\(s\)\s*:\s*(\S+)') { F EXTERNAL "winhttp:$($Matches[1])" "WinHTTP proxy set: $($Matches[1])" }
$mdm = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' | Where-Object { $e = Get-ItemProperty $_.PSPath; $e.ProviderID -and $e.ProviderID -notmatch '^(Local|Deploy|Cloud) Authority$|^WMI_Bridge_Server$' -and ($e.UPN -or $e.DiscoveryServiceFullURL) }
foreach ($m in $mdm) { $pp = Get-ItemProperty $m.PSPath; F EXTERNAL "mdm:$($pp.ProviderID)" "Device is enrolled in remote management (MDM): $($pp.ProviderID) $($pp.UPN)" }

# ================================================================ LOCAL: protection status
$mp = Get-MpComputerStatus
if ($mp) {
  if (-not $mp.RealTimeProtectionEnabled) { F LOCAL "defender-rt-off" "Microsoft Defender real-time protection is OFF" }
  if (-not $mp.AntivirusEnabled) { F LOCAL "defender-off" "Microsoft Defender antivirus is disabled" }
  if ($mp.AntivirusEnabled -and $mp.AntivirusSignatureAge -gt 7 -and $mp.AntivirusSignatureAge -lt 65535) { F LOCAL "defender-old" "Defender signatures are $($mp.AntivirusSignatureAge) days old" }
}
$pref = Get-MpPreference
foreach ($x in @($pref.ExclusionPath) + @($pref.ExclusionProcess) + @($pref.ExclusionExtension)) { if ($x -and $x -notmatch 'N/A: Must be') { F LOCAL "defender-excl:$x" "Defender exclusion (malware often adds these): $x" } }
Get-NetFirewallProfile | Where-Object { -not $_.Enabled } | ForEach-Object { F LOCAL "fw-off:$($_.Name)" "Windows Firewall is OFF for the $($_.Name) profile" }
$uac = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA
if ($uac -eq 0) { F LOCAL "uac-off" "User Account Control (UAC) is disabled" }

# ================================================================ LOCAL: persistence
$runKeys = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
$susp = 'AppData\\Local\\Temp|\\Temp\\|\\Users\\Public\\|\\ProgramData\\[^\\]+\.exe|powershell.*(-enc|-e |hidden|downloadstring|iex)|mshta|rundll32.*,|regsvr32.*/i:http|wscript|cscript|bitsadmin|certutil.*-urlcache'
foreach ($rk in $runKeys) {
  $props = Get-ItemProperty $rk
  if (-not $props) { continue }
  foreach ($pr in $props.PSObject.Properties) {
    if ($pr.Name -like 'PS*') { continue }
    $v = [string]$pr.Value
    $tag = if ($v -match $susp) { 'SUSPICIOUS startup entry' } else { 'Startup entry' }
    F LOCAL "run:${rk}:$($pr.Name)" "${tag}: $($pr.Name) -> $($v.Substring(0, [Math]::Min(150, $v.Length)))"
  }
}
foreach ($sf in @("$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")) {
  Get-ChildItem $sf -File | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object { F LOCAL "startup:$($_.FullName)" "Startup folder item: $($_.FullName)" }
}
Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' -and $_.TaskName -notlike 'backdoor-watch*' } | ForEach-Object {
  $a = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; '
  $tag = if ($a -match $susp) { 'SUSPICIOUS scheduled task' } else { 'Scheduled task' }
  F LOCAL "task:$($_.TaskPath)$($_.TaskName)" "${tag}: $($_.TaskPath)$($_.TaskName) -> $($a.Substring(0, [Math]::Min(150, $a.Length)))"
}
Get-CimInstance Win32_Service | Where-Object { $_.StartMode -eq 'Auto' -and $_.PathName -and $_.PathName -notmatch '(?i)\\Windows\\(system32|SysWOW64|servicing)|svchost' } | ForEach-Object {
  $path = ($_.PathName -replace '^"([^"]+)".*', '$1') -replace '^(\S+\.exe).*', '$1'
  $sig = (Get-AuthenticodeSignature $path).Status
  $sev = if ($sig -ne 'Valid' -or $_.PathName -match $susp) { 'unsigned/suspicious ' } else { '' }
  F LOCAL "service:$($_.Name)" "Auto-start ${sev}service: $($_.Name) -> $path ($sig)"
}
Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer | ForEach-Object { F LOCAL "wmi:$($_.Name)" "WMI persistence (event consumer runs a command): $($_.Name) -> $($_.CommandLineTemplate)" }
$hosts = Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" | Where-Object { $_ -match '^\s*[^#\s]' -and $_ -notmatch 'localhost' }
foreach ($h in $hosts) { F LOCAL "hosts:$h" "hosts file entry: $h" }
Get-LocalGroupMember -Group 'Administrators' | ForEach-Object { F LOCAL "admin:$($_.Name)" "Administrator account: $($_.Name)" }
Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | ForEach-Object { $_.ServerAddresses } | Select-Object -Unique | ForEach-Object { F LOCAL "dns:$_" "DNS server in use: $_" }
Get-Process | Where-Object { $_.Path -match '(?i)\\AppData\\Local\\Temp\\|\\Users\\Public\\|\\Windows\\Temp\\' } | ForEach-Object { F LOCAL "proc:$($_.Path)" "Process running from a temp/public folder: $($_.Path)" }

# outbound context
$estab | Where-Object { -not (IsPrivate $_.RemoteAddress) } | Group-Object { "$(PName $_.OwningProcess) -> $($_.RemoteAddress)" } | Sort-Object Count -Descending | Select-Object -First 20 | ForEach-Object { C outbound "$($_.Name) x$($_.Count)" }

# ================================================================ LAN devices (only on private networks)
$route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1
$myip = (Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $route.ifIndex | Select-Object -First 1).IPAddress
$gw = $route.NextHop
if ($env:BW_NO_LAN -ne '1' -and $myip -and (IsPrivate $myip) -and -not $publicIp -and $myip -match '^(192\.168|10\.)') {
  $net = $myip -replace '\.\d+$', ''
  $pings = 1..254 | ForEach-Object { $p = New-Object Net.NetworkInformation.Ping; @{ ip = "$net.$_"; t = $p.SendPingAsync("$net.$_", 400) } }
  try { [Threading.Tasks.Task]::WaitAll(@($pings | ForEach-Object { $_.t })) } catch {}
  $devs = Get-NetNeighbor -AddressFamily IPv4 -InterfaceIndex $route.ifIndex | Where-Object { $_.State -in 'Reachable', 'Stale', 'Delay', 'Probe', 'Permanent' -and $_.LinkLayerAddress -and $_.LinkLayerAddress -ne 'FF-FF-FF-FF-FF-FF' -and $_.LinkLayerAddress -ne '00-00-00-00-00-00' -and $_.IPAddress -match "^$([regex]::Escape($net))\." }
  foreach ($d in $devs) { F LAN "device:$($d.LinkLayerAddress.ToLower() -replace '-', ':')" "Device on your network: $($d.IPAddress) $($d.LinkLayerAddress)" }
  $risky = 21, 23, 135, 139, 445, 1080, 2323, 3306, 3389, 4444, 5555, 5900, 5901, 6379, 7547, 8291, 9200, 27017, 31337
  $probes = foreach ($d in $devs) { foreach ($p in $risky) { $c = New-Object Net.Sockets.TcpClient; @{ ip = $d.IPAddress; p = $p; c = $c; t = $c.ConnectAsync($d.IPAddress, $p) } } }
  Start-Sleep -Milliseconds 1500
  foreach ($pr in $probes) {
    if ($pr.t.Status -eq 'RanToCompletion' -and $pr.c.Connected) {
      $ip = $pr.ip; $p = $pr.p
      switch ($p) {
        7547 { if ($ip -eq $gw) { F EXTERNAL "tr069:$ip" "Router $ip runs TR-069 (port 7547): the ISP can remotely manage the router" } else { F LAN "port:${ip}:$p" "$ip has TR-069 port 7547 open" } }
        { $_ -in 4444, 31337, 2323 } { F EXTERNAL "backdoor:${ip}:$p" "$ip has a classic backdoor port open: $p" }
        5555 { F LAN "port:${ip}:5555" "${ip}: Android ADB debugging open on 5555" }
        23 { F LAN "port:${ip}:23" "${ip}: Telnet open on 23 (unencrypted remote shell)" }
        3389 { F LAN "port:${ip}:3389" "${ip}: Remote Desktop (RDP) open on 3389" }
        { $_ -in 5900, 5901 } { F LAN "port:${ip}:$p" "${ip}: VNC screen sharing open on $p" }
        default { F LAN "port:${ip}:$p" "$ip has port $p open" }
      }
    }
    $pr.c.Close()
  }
} else { C note "LAN scan skipped (public IP, virtual network, or BW_NO_LAN=1)" }
exit 0
