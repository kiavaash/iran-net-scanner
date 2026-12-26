<#
.SYNOPSIS
  Iran Direct Network Diagnostic Scanner v2.0 (Cloudflare, WARP, MASQUE, Windscribe).
  Zero dependencies, read-only probes, no admin needed, PowerShell 5.1+ compatible.
  Privacy-first: never sends telemetry, never reads VPN keys, masks public IP.
  Run with VPN / Proxy turned OFF for accurate local ISP measurements.

.PARAMETER CustomDomain
  Optional Cloudflare-proxied domain to use as SNI/Host for Clean IP checks.

.PARAMETER WindscribeEndpoint
  Optional endpoint (IP:Port or Host:Port) to test reachability against.

.PARAMETER SkipSpeedTest
  Skip the 5MB download / 2MB upload Cloudflare speed baseline test.

.PARAMETER NoConfigScan
  Skip checking Downloads/Desktop/current folder for .conf/.ovpn endpoint lines.

.PARAMETER ShowConfigNames
  Include local config file names (not contents/keys) when config scan finds endpoints.

.PARAMETER Json
  Also save a machine-readable JSON report (iran_diag_report.json).

.PARAMETER Force
  Run without interactive prompts even if a VPN adapter appears active.
#>
param(
    [string]$CustomDomain = "",
    [string]$WindscribeEndpoint = "",
    [switch]$SkipSpeedTest,
    [switch]$NoConfigScan,
    [switch]$ShowConfigNames,
    [switch]$Json,
    [switch]$Force
)

$ErrorActionPreference = "SilentlyContinue"
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
} catch {}

$ScriptVersion = "2.0.0"
$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$ReportPath = Join-Path $ScriptDir "iran_diag_report.txt"
$JsonReportPath = Join-Path $ScriptDir "iran_diag_report.json"
$Lines = New-Object System.Collections.Generic.List[string]

$ReportData = [ordered]@{
    version          = $ScriptVersion
    timestamp_utc    = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    os               = [System.Environment]::OSVersion.VersionString
    ps_version       = $PSVersionTable.PSVersion.ToString()
    interface        = @()
    global_ipv6      = $false
    path_mtu         = $null
    recommended_mtu  = [ordered]@{ single_wg = $null; nested_wg = $null }
    dns              = [ordered]@{}
    dns_poisoned     = @()
    doh              = [ordered]@{}
    stun             = @()
    udp_ok           = $false
    warp_api_tls     = $null
    warp_edges       = @()
    cf_sni_tested    = ""
    cf_clean_ips     = @()
    cf_restricted_1034 = @()
    cf_port_matrix   = [ordered]@{}
    windscribe_api   = @()
    config_endpoints = @()
    speed            = [ordered]@{ download_mbps = $null; upload_mbps = $null }
    http3_status     = "skipped"
}

function Add-Line {
    param([string]$Text = "", [string]$Color = "Gray")
    $Lines.Add($Text) | Out-Null
    Write-Host $Text -ForegroundColor $Color
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Content)
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8)
}

function Mask-IP {
    param([string]$Ip)
    if (-not $Ip) { return "unknown" }
    $parts = $Ip.Split('.')
    if ($parts.Count -eq 4) {
        return "$($parts[0]).$($parts[1]).$($parts[2]).xxx"
    }
    return "masked"
}

function Classify-TlsError {
    param($Exception)
    $msg = ""
    if ($Exception) {
        $msg = $Exception.Message
        if ($Exception.InnerException -and $Exception.InnerException.Message) {
            $msg = "$msg | $($Exception.InnerException.Message)"
        }
    }
    if ($msg -match 'timed out|timeout') { return "TLS_TIMEOUT" }
    if ($msg -match 'reset|forcibly closed|aborted|EOF|unexpectedly closed') { return "TLS_RESET" }
    if ($msg -match 'authentication failed|handshake') { return "TLS_HANDSHAKE_FAIL" }
    return "TLS_FAIL"
}

function Test-TcpPort {
    param([string]$HostOrIp, [int]$Port, [int]$TimeoutMs = 1500)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $client.BeginConnect($HostOrIp, $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            $client.Close()
            return @{ Ok = $false; Ms = -1; Err = "TIMEOUT" }
        }
        $client.EndConnect($ar)
        $sw.Stop()
        $client.Close()
        return @{ Ok = $true; Ms = [int]$sw.ElapsedMilliseconds; Err = "" }
    } catch {
        $sw.Stop()
        try { $client.Close() } catch {}
        return @{ Ok = $false; Ms = [int]$sw.ElapsedMilliseconds; Err = "RESET_OR_FAIL" }
    }
}

function Test-TlsHandshake {
    param(
        [string]$Ip,
        [int]$Port,
        [string]$Sni,
        [int]$TimeoutMs = 2000,
        [switch]$CheckCfTrace
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $client.ReceiveTimeout = $TimeoutMs
        $client.SendTimeout = $TimeoutMs
        $ar = $client.BeginConnect($Ip, $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            $client.Close()
            return @{ Ok = $false; TcpMs = -1; TlsMs = -1; Proto = ""; HttpStatus = 0; TraceStatus = "TCP_TIMEOUT"; Colo = ""; Err = "TCP_TIMEOUT" }
        }
        $client.EndConnect($ar)
        $tcpMs = [int]$sw.ElapsedMilliseconds

        $cb = [System.Net.Security.RemoteCertificateValidationCallback]{ param($s, $c, $ch, $e) return $true }
        $ssl = New-Object System.Net.Security.SslStream($client.GetStream(), $false, $cb)
        $ssl.ReadTimeout = $TimeoutMs
        $ssl.WriteTimeout = $TimeoutMs
        $ssl.AuthenticateAsClient($Sni)
        $tlsMs = [int]$sw.ElapsedMilliseconds
        $proto = $ssl.SslProtocol.ToString()

        $httpStatus = 0
        $traceStatus = "TLS_ONLY"
        $colo = ""

        if ($CheckCfTrace) {
            try {
                $reqStr = "GET /cdn-cgi/trace HTTP/1.1`r`nHost: $Sni`r`nUser-Agent: Mozilla/5.0`r`nConnection: close`r`n`r`n"
                $reqBytes = [System.Text.Encoding]::ASCII.GetBytes($reqStr)
                $ssl.Write($reqBytes, 0, $reqBytes.Length)
                $ssl.Flush()

                $buf = New-Object byte[] 2048
                $sb = New-Object System.Text.StringBuilder
                $total = 0
                while ($total -lt 8192) {
                    $read = 0
                    try {
                        $read = $ssl.Read($buf, 0, $buf.Length)
                    } catch {
                        break
                    }
                    if ($read -le 0) { break }
                    $sb.Append([System.Text.Encoding]::UTF8.GetString($buf, 0, $read)) | Out-Null
                    $total += $read
                    $cur = $sb.ToString()
                    if ($cur -match 'colo=[A-Z]{3}' -or $cur -match 'error code:\s*1034|Edge IP Restricted') {
                        break
                    }
                }
                $body = $sb.ToString()
                if ($body -match '^HTTP/\d\.\d\s+(\d{3})') {
                    $httpStatus = [int]$matches[1]
                }
                if ($body -match 'error code:\s*1034|Edge IP Restricted') {
                    $traceStatus = "RESTRICTED_1034"
                } elseif ($body -match 'colo=([A-Z]{3})') {
                    $colo = $matches[1]
                    $traceStatus = "OK"
                } elseif ($httpStatus -gt 0) {
                    $traceStatus = "HTTP_$httpStatus"
                } else {
                    $traceStatus = "NO_HTTP_RESP"
                }
            } catch {
                $traceStatus = "HTTP_ERR"
            }
        }

        $sw.Stop()
        try { $ssl.Close() } catch {}
        try { $client.Close() } catch {}
        return @{
            Ok          = $true
            TcpMs       = $tcpMs
            TlsMs       = $tlsMs
            Proto       = $proto
            HttpStatus  = $httpStatus
            TraceStatus = $traceStatus
            Colo        = $colo
            Err         = ""
        }
    } catch {
        $sw.Stop()
        try { $client.Close() } catch {}
        $errCode = Classify-TlsError -Exception $_.Exception
        return @{ Ok = $false; TcpMs = -1; TlsMs = [int]$sw.ElapsedMilliseconds; Proto = ""; HttpStatus = 0; TraceStatus = $errCode; Colo = ""; Err = $errCode }
    }
}

function Test-StunUdp {
    param([string]$Server, [int]$Port, [int]$TimeoutMs = 2000)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $udp = New-Object System.Net.Sockets.UdpClient
    try {
        $udp.Client.ReceiveTimeout = $TimeoutMs
        $udp.Client.SendTimeout = $TimeoutMs
        $ips = [System.Net.Dns]::GetHostAddresses($Server) | Where-Object { $_.AddressFamily -eq 'InterNetwork' }
        if (-not $ips) {
            return @{ Ok = $false; Ms = -1; Mapped = ""; Err = "DNS_FAIL" }
        }
        $ip = $ips[0]
        # RFC 5389 STUN Binding Request (20 bytes)
        $req = New-Object byte[] 20
        $req[0] = 0x00; $req[1] = 0x01
        $req[2] = 0x00; $req[3] = 0x00
        $req[4] = 0x21; $req[5] = 0x12; $req[6] = 0xA4; $req[7] = 0x42
        $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
        $tx = New-Object byte[] 12
        $rng.GetBytes($tx)
        [Array]::Copy($tx, 0, $req, 8, 12)

        $ep = New-Object System.Net.IPEndPoint($ip, $Port)
        $null = $udp.Send($req, $req.Length, $ep)
        $remoteEp = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $resp = $udp.Receive([ref]$remoteEp)
        $sw.Stop()
        $udp.Close()

        if ($resp.Length -ge 20 -and $resp[0] -eq 0x01 -and $resp[1] -eq 0x01) {
            $mapped = "masked"
            $pos = 20
            while ($pos + 4 -le $resp.Length) {
                $attrType = ([int]$resp[$pos] -shl 8) -bor $resp[$pos + 1]
                $attrLen  = ([int]$resp[$pos + 2] -shl 8) -bor $resp[$pos + 3]
                $pos += 4
                if ($attrType -eq 0x0020 -and $attrLen -ge 8 -and ($pos + 8) -le $resp.Length) {
                    if ($resp[$pos + 1] -eq 0x01) {
                        $mPort = (([int]$resp[$pos + 2] -shl 8) -bor $resp[$pos + 3]) -bxor 0x2112
                        $b0 = $resp[$pos + 4] -bxor 0x21
                        $b1 = $resp[$pos + 5] -bxor 0x12
                        $b2 = $resp[$pos + 6] -bxor 0xA4
                        $b3 = $resp[$pos + 7] -bxor 0x42
                        $mapped = (Mask-IP "$b0.$b1.$b2.$b3") + ":$mPort"
                    }
                    break
                }
                $pad = (4 - ($attrLen % 4)) % 4
                $pos += $attrLen + $pad
            }
            return @{ Ok = $true; Ms = [int]$sw.ElapsedMilliseconds; Mapped = $mapped; Err = "" }
        }
        return @{ Ok = $false; Ms = [int]$sw.ElapsedMilliseconds; Mapped = ""; Err = "BAD_STUN_RESP" }
    } catch {
        $sw.Stop()
        try { $udp.Close() } catch {}
        return @{ Ok = $false; Ms = [int]$sw.ElapsedMilliseconds; Mapped = ""; Err = "UDP_TIMEOUT_OR_BLOCKED" }
    }
}

function Test-IcmpPing {
    param([string]$Target, [int]$Count = 3, [int]$TimeoutMs = 1200)
    $ping = New-Object System.Net.NetworkInformation.Ping
    $rtts = New-Object System.Collections.Generic.List[int]
    $ok = 0
    for ($i = 0; $i -lt $Count; $i++) {
        try {
            $r = $ping.Send($Target, $TimeoutMs)
            if ($r -and $r.Status -eq 'Success') {
                $ok++
                $rtts.Add([int]$r.RoundtripTime) | Out-Null
            }
        } catch {}
    }
    $loss = [int][Math]::Round((($Count - $ok) / [double]$Count) * 100)
    $avg = if ($rtts.Count -gt 0) { [int][Math]::Round(($rtts | Measure-Object -Average).Average) } else { -1 }
    return @{ Ok = ($ok -gt 0); Sent = $Count; Recv = $ok; LossPct = $loss; AvgMs = $avg }
}

function Find-PathMtu {
    param([string]$Target)
    $ping = New-Object System.Net.NetworkInformation.Ping
    $opts = New-Object System.Net.NetworkInformation.PingOptions(64, $true)
    try {
        $chk = $ping.Send($Target, 1200, (New-Object byte[] 64), $opts)
        if (-not $chk -or $chk.Status -ne 'Success') { return -1 }
    } catch {
        return -1
    }
    $lo = 1000
    $hi = 1472
    $best = -1
    while ($lo -le $hi) {
        $mid = [int][Math]::Floor(($lo + $hi) / 2)
        $buf = New-Object byte[] $mid
        try {
            $r = $ping.Send($Target, 1200, $buf, $opts)
            if ($r -and $r.Status -eq 'Success') {
                $best = $mid
                $lo = $mid + 1
            } else {
                $hi = $mid - 1
            }
        } catch {
            $hi = $mid - 1
        }
    }
    if ($best -gt 0) { return ($best + 28) }
    return -1
}

function Resolve-SystemDns {
    param([string]$Domain)
    try {
        $ips = [System.Net.Dns]::GetHostAddresses($Domain) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.IPAddressToString }
        if ($ips) { return ($ips -join ",") }
        return "NO_A_RECORD"
    } catch {
        return "DNS_ERROR"
    }
}

function Test-DohEndpoint {
    param([string]$Name, [string]$Url)
    try {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $resp = Invoke-RestMethod -Uri $Url -Headers @{ "Accept" = "application/dns-json" } -TimeoutSec 4
        $sw.Stop()
        $ansIps = ($resp.Answer | Where-Object { $_.type -eq 1 } | ForEach-Object { $_.data }) -join ","
        if ($ansIps) {
            return @{ Ok = $true; Ms = [int]$sw.ElapsedMilliseconds; Ips = $ansIps; Name = $Name }
        }
        return @{ Ok = $false; Ms = [int]$sw.ElapsedMilliseconds; Ips = ""; Name = $Name }
    } catch {
        return @{ Ok = $false; Ms = -1; Ips = ""; Name = $Name }
    }
}

function Find-ConfigEndpoints {
    # Scans current dir, Downloads, and Desktop for .conf / .ovpn files.
    # ONLY reads Endpoint / remote host:port lines - NEVER reads or logs keys/passwords.
    $found = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    $dirs = @(
        $ScriptDir,
        (Join-Path $env:USERPROFILE "Downloads"),
        (Join-Path $env:USERPROFILE "Desktop")
    ) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique

    foreach ($d in $dirs) {
        $files = Get-ChildItem -Path $d -Include "*.conf","*.ovpn" -File -ErrorAction SilentlyContinue | Select-Object -First 20
        foreach ($f in $files) {
            if ($f.Length -gt 262144) { continue }
            $ep = ""
            $kind = ""
            foreach ($line in (Get-Content -Path $f.FullName -TotalCount 120 -ErrorAction SilentlyContinue)) {
                if ($line -match '^\s*Endpoint\s*=\s*([^\s#]+)') {
                    $ep = $matches[1].Trim()
                    $kind = "WG"
                    break
                }
                if ($line -match '^\s*remote\s+([^\s]+)\s+(\d+)') {
                    $ep = "$($matches[1]):$($matches[2])"
                    $kind = "OVPN"
                    break
                }
            }
            if ($ep -and -not $seen.ContainsKey($ep)) {
                $seen[$ep] = $true
                $label = if ($ShowConfigNames) { $f.Name } else { "config#$($found.Count + 1)" }
                $found.Add([PSCustomObject]@{ Kind = $kind; Endpoint = $ep; Label = $label }) | Out-Null
            }
            if ($found.Count -ge 5) { return $found }
        }
    }
    return $found
}

Clear-Host
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Iran Direct Network Diagnostic Scanner v$ScriptVersion" -ForegroundColor Cyan
Write-Host "  Cloudflare Clean IP | WARP | MASQUE | DNS | UDP | MTU" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "Read-only & private: no admin, no telemetry, no keys read." -ForegroundColor Gray
Write-Host "Please wait ~45-90 seconds..." -ForegroundColor Gray
Write-Host ""

# 0) VPN / Tunnel detection
$vpnAdapters = Get-NetAdapter | Where-Object {
    $_.Status -eq 'Up' -and (
        $_.InterfaceDescription -match 'Windscribe|WireGuard|Wintun|TAP-Windows|Cloudflare|WARP|OpenVPN|TUN|Sing|Hiddify|v2ray|Xray|Proton|Mullvad' -or
        $_.Name -match 'Windscribe|WireGuard|WARP|OpenVPN|TUN|Hiddify|v2ray|Nekoray|Proton|Mullvad'
    )
}
if ($vpnAdapters -and -not $Force) {
    Write-Host "[WARNING] Active VPN/Tunnel adapter detected:" -ForegroundColor Yellow
    foreach ($a in $vpnAdapters) {
        Write-Host "  - $($a.Name) ($($a.InterfaceDescription))" -ForegroundColor Yellow
    }
    Write-Host "For accurate ISP results, turn OFF your VPN first!" -ForegroundColor Yellow
    $ans = Read-Host "Press Enter to exit, or type YES to run anyway"
    if ($ans -ne "YES") { exit 1 }
}

Add-Line "=== IRAN NETWORK DIAGNOSTIC REPORT (v$ScriptVersion) ===" "Cyan"
Add-Line "Timestamp (UTC): $($ReportData.timestamp_utc)"
Add-Line "OS: $($ReportData.os) | PS: $($ReportData.ps_version)"
Add-Line ""

# 1) Local Network & IPv6
Add-Line "[1/7] Local Interface & IPv6 Check" "Green"
$defaultRoutes = Get-NetRoute -DestinationPrefix "0.0.0.0/0" | Sort-Object RouteMetric | Select-Object -First 2
foreach ($rt in $defaultRoutes) {
    $ad = Get-NetAdapter -InterfaceIndex $rt.InterfaceIndex
    $ipIf = Get-NetIPInterface -InterfaceIndex $rt.InterfaceIndex -AddressFamily IPv4
    if ($ad -and $ipIf) {
        Add-Line "  IF: $($ad.Name) | MTU: $($ipIf.NlMtu) | Desc: $($ad.InterfaceDescription)"
        $ReportData.interface += [ordered]@{ name = $ad.Name; mtu = $ipIf.NlMtu; desc = $ad.InterfaceDescription }
    }
}
$ipv6 = Get-NetIPAddress -AddressFamily IPv6 | Where-Object { $_.PrefixOrigin -ne 'WellKnown' -and $_.IPAddress -notmatch '^fe80|^fd|^fc' }
if ($ipv6) {
    Add-Line "  Global IPv6: YES ($($ipv6.Count) addr)"
    $ReportData.global_ipv6 = $true
} else {
    Add-Line "  Global IPv6: NO"
}
Add-Line ""

# 2) Path MTU Discovery
Add-Line "[2/7] Path MTU Discovery (DF Ping - Upload Bottleneck Check)" "Green"
$mtuTargets = @("1.1.1.1", "8.8.8.8", "162.159.192.1")
$bestMtu = -1
foreach ($t in $mtuTargets) {
    $m = Find-PathMtu -Target $t
    if ($m -gt 0) {
        Add-Line "  $t -> Path MTU = $m"
        if ($bestMtu -lt 0 -or $m -lt $bestMtu) { $bestMtu = $m }
    } else {
        Add-Line "  $t -> ICMP/DF failed" "Yellow"
    }
}
if ($bestMtu -gt 0) {
    $singleWg = [Math]::Min(1420, ($bestMtu - 80))
    $doubleWg = [Math]::Min(1280, ($bestMtu - 160))
    $ReportData.path_mtu = $bestMtu
    $ReportData.recommended_mtu.single_wg = $singleWg
    $ReportData.recommended_mtu.nested_wg = $doubleWg
    Add-Line "  Recommended MTU -> Single WG: $singleWg | Nested (WARP+VPN): $doubleWg" "Cyan"
}
Add-Line ""

# 3) DNS Poisoning & DoH Check
Add-Line "[3/7] DNS Poisoning & DoH Check" "Green"
$dnsHosts = @("cloudflare.com", "api.cloudflareclient.com", "engage.cloudflareclient.com", "workers.dev", "pages.dev", "windscribe.com", "api.windscribe.com", "github.com")
if ($CustomDomain) { $dnsHosts += $CustomDomain }
$poisonedCount = 0
foreach ($h in $dnsHosts) {
    $res = Resolve-SystemDns -Domain $h
    $isPoisoned = ($res -match '^10\.10\.34\.|,10\.10\.34\.')
    $flag = if ($isPoisoned) { " [POISONED!]" } else { "" }
    $col = if ($isPoisoned) { "Red" } else { "Gray" }
    if ($isPoisoned) {
        $poisonedCount++
        $ReportData.dns_poisoned += $h
    }
    $ReportData.dns[$h] = $res
    Add-Line "  $h -> $res$flag" $col
}

$dohChecks = @(
    @{ Name = "1.1.1.1";            Url = "https://1.1.1.1/dns-query?name=cloudflare.com&type=A" },
    @{ Name = "cloudflare-dns.com"; Url = "https://cloudflare-dns.com/dns-query?name=cloudflare.com&type=A" },
    @{ Name = "dns.google";         Url = "https://dns.google/resolve?name=cloudflare.com&type=A" }
)
foreach ($dc in $dohChecks) {
    $dr = Test-DohEndpoint -Name $dc.Name -Url $dc.Url
    $ReportData.doh[$dc.Name] = [ordered]@{ ok = $dr.Ok; ms = $dr.Ms; ips = $dr.Ips }
    if ($dr.Ok) {
        Add-Line "  DoH ($($dc.Name)) -> OK ($($dr.Ms) ms) [$($dr.Ips)]" "Cyan"
    } else {
        Add-Line "  DoH ($($dc.Name)) -> FAILED" "Yellow"
    }
}
Add-Line ""

# 4) Real Outbound UDP Check via STUN
Add-Line "[4/7] Outbound UDP Check (RFC 5389 STUN)" "Green"
$stunTargets = @(
    @{ Host = "stun.cloudflare.com"; Port = 3478 },
    @{ Host = "stun.cloudflare.com"; Port = 53 },
    @{ Host = "stun.l.google.com";   Port = 19302 }
)
$udpOkAny = $false
foreach ($st in $stunTargets) {
    $r = Test-StunUdp -Server $st.Host -Port $st.Port -TimeoutMs 2500
    $ReportData.stun += [ordered]@{ target = "$($st.Host):$($st.Port)"; ok = $r.Ok; ms = $r.Ms; mapped = $r.Mapped; err = $r.Err }
    if ($r.Ok) {
        $udpOkAny = $true
        Add-Line "  $($st.Host):$($st.Port) -> UDP_OK ($($r.Ms) ms) mapped=$($r.Mapped)" "Cyan"
    } else {
        Add-Line "  $($st.Host):$($st.Port) -> $($r.Err)" "Yellow"
    }
}
$ReportData.udp_ok = $udpOkAny
Add-Line ""

# 5) Cloudflare WARP & MASQUE Ingress Endpoints
Add-Line "[5/7] Cloudflare WARP & MASQUE Edge Probe (ICMP + TCP/TLS 443)" "Green"
Add-Line "  Note: .1 hosts are for MASQUE HTTP/3 (UDP); .2 hosts carry MASQUE HTTP/2 (TCP)." "Gray"
$reg = Test-TlsHandshake -Ip "api.cloudflareclient.com" -Port 443 -Sni "api.cloudflareclient.com" -TimeoutMs 3000
$ReportData.warp_api_tls = if ($reg.Ok) { "TLS_OK($($reg.TlsMs)ms)" } else { $reg.Err }
if ($reg.Ok) {
    Add-Line "  WARP API (api.cloudflareclient.com:443) -> TLS_OK ($($reg.TlsMs) ms, $($reg.Proto))" "Cyan"
} else {
    Add-Line "  WARP API (api.cloudflareclient.com:443) -> $($reg.Err)" "Yellow"
}

$warpIps = @(
    @{ Ip = "162.159.198.1"; Tag = "MASQUE-H3" },
    @{ Ip = "162.159.197.1"; Tag = "MASQUE-H3" },
    @{ Ip = "162.159.198.2"; Tag = "MASQUE-H2" },
    @{ Ip = "162.159.197.2"; Tag = "MASQUE-H2" },
    @{ Ip = "162.159.192.1"; Tag = "WG" },
    @{ Ip = "162.159.193.1"; Tag = "WG" },
    @{ Ip = "162.159.195.1"; Tag = "WG" },
    @{ Ip = "188.114.96.1";  Tag = "WG" },
    @{ Ip = "188.114.97.1";  Tag = "WG" },
    @{ Ip = "188.114.98.1";  Tag = "WG" },
    @{ Ip = "188.114.99.1";  Tag = "WG" }
)
$bestMasqueH2 = $null
$bestWarpWg = $null
foreach ($w in $warpIps) {
    $p = Test-IcmpPing -Target $w.Ip -Count 3 -TimeoutMs 1200
    $t443 = Test-TcpPort -HostOrIp $w.Ip -Port 443 -TimeoutMs 1200
    $tcpStr = if ($t443.Ok) { "TCP443=$($t443.Ms)ms" } else { "TCP443=FAIL" }
    $tlsStr = ""
    $h2TlsOk = $false
    if ($w.Tag -eq "MASQUE-H2" -and $t443.Ok) {
        $mt = Test-TlsHandshake -Ip $w.Ip -Port 443 -Sni "cloudflareaccess.com" -TimeoutMs 2200
        if ($mt.Ok) {
            $tlsStr = " | TLS=OK($($mt.TlsMs)ms)"
            $h2TlsOk = $true
        } else {
            $tlsStr = " | TLS=$($mt.Err)"
        }
    }
    $ReportData.warp_edges += [ordered]@{
        tag = $w.Tag; ip = $w.Ip; icmp_recv = $p.Recv; icmp_sent = $p.Sent
        loss_pct = $p.LossPct; avg_ms = $p.AvgMs; tcp443_ms = $t443.Ms; h2_tls_ok = $h2TlsOk
    }
    if ($w.Tag -eq "MASQUE-H2" -and $p.Ok -and $t443.Ok) {
        if (-not $bestMasqueH2 -or ($p.LossPct -lt $bestMasqueH2.LossPct) -or ($p.LossPct -eq $bestMasqueH2.LossPct -and $p.AvgMs -lt $bestMasqueH2.AvgMs)) {
            $bestMasqueH2 = [PSCustomObject]@{ Ip = $w.Ip; LossPct = $p.LossPct; AvgMs = $p.AvgMs; TlsOk = $h2TlsOk }
        }
    }
    if ($w.Tag -eq "WG" -and $p.Ok) {
        if (-not $bestWarpWg -or ($p.LossPct -lt $bestWarpWg.LossPct) -or ($p.LossPct -eq $bestWarpWg.LossPct -and $p.AvgMs -lt $bestWarpWg.AvgMs)) {
            $bestWarpWg = [PSCustomObject]@{ Ip = $w.Ip; LossPct = $p.LossPct; AvgMs = $p.AvgMs }
        }
    }
    $col = if ($p.Ok -and $p.LossPct -eq 0) { "Cyan" } elseif ($p.Ok) { "Yellow" } else { "Red" }
    Add-Line ("  [{0,-9}] {1,-15} | ICMP: {2}/{3} loss={4}% avg={5}ms | {6}{7}" -f $w.Tag, $w.Ip, $p.Recv, $p.Sent, $p.LossPct, $p.AvgMs, $tcpStr, $tlsStr) $col
}
Add-Line ""

# 6) Cloudflare CDN Clean IP & Error 1034 Filter + Multi-Port Probe
Add-Line "[6/7] Cloudflare CDN Clean IP & Error 1034 Check (TLS + /cdn-cgi/trace)" "Green"
$sniHost = if ($CustomDomain) { $CustomDomain } else { "cloudflare.com" }
$ReportData.cf_sni_tested = $sniHost
Add-Line "  SNI/Host tested: $sniHost"
$cfCandidates = @(
    "104.16.0.1", "104.16.132.229", "104.17.0.1", "104.18.0.1", "104.19.0.1",
    "104.20.0.1", "104.21.0.1", "104.22.0.1", "104.24.0.1", "104.26.0.1",
    "104.27.0.1", "172.64.0.1", "172.66.0.1", "172.67.0.1", "172.67.128.1",
    "162.158.0.1", "162.159.0.1", "162.159.135.42", "162.159.138.6",
    "188.114.96.3", "188.114.97.3", "188.114.98.3", "188.114.99.3",
    "141.101.64.1", "141.101.120.1", "198.41.128.1", "198.41.200.1",
    "108.162.192.1", "103.21.244.1", "103.22.200.1", "103.31.4.1"
)
$usableIps = New-Object System.Collections.Generic.List[object]
$restrictedIps = New-Object System.Collections.Generic.List[object]
$otherTlsIps = New-Object System.Collections.Generic.List[object]

foreach ($ip in $cfCandidates) {
    $res = Test-TlsHandshake -Ip $ip -Port 443 -Sni $sniHost -TimeoutMs 1800 -CheckCfTrace
    if ($res.Ok) {
        $obj = [PSCustomObject]@{
            Ip          = $ip
            TcpMs       = $res.TcpMs
            TlsMs       = $res.TlsMs
            Proto       = $res.Proto
            TraceStatus = $res.TraceStatus
            Colo        = $res.Colo
        }
        if ($res.TraceStatus -eq "RESTRICTED_1034") {
            $restrictedIps.Add($obj) | Out-Null
            $ReportData.cf_restricted_1034 += $ip
        } elseif ($res.TraceStatus -eq "OK") {
            $usableIps.Add($obj) | Out-Null
        } else {
            $otherTlsIps.Add($obj) | Out-Null
        }
    }
}

$reachableTotal = $usableIps.Count + $restrictedIps.Count + $otherTlsIps.Count
Add-Line "  Reachable TLS 443: $reachableTotal/$($cfCandidates.Count) | Usable (non-1034): $($usableIps.Count) | Restricted (1034): $($restrictedIps.Count)"

$topUsable = @($usableIps | Sort-Object TlsMs | Select-Object -First 10)
foreach ($g in $topUsable) {
    $coloStr = if ($g.Colo) { " | colo=$($g.Colo)" } else { "" }
    Add-Line ("  CLEAN: {0,-15} | TCP={1,3}ms | TLS={2,3}ms | {3}{4}" -f $g.Ip, $g.TcpMs, $g.TlsMs, $g.Proto, $coloStr) "Cyan"
    $ReportData.cf_clean_ips += [ordered]@{ ip = $g.Ip; tcp_ms = $g.TcpMs; tls_ms = $g.TlsMs; proto = $g.Proto; colo = $g.Colo; status = "OK" }
}
if ($topUsable.Count -eq 0 -and $otherTlsIps.Count -gt 0) {
    foreach ($g in ($otherTlsIps | Sort-Object TlsMs | Select-Object -First 8)) {
        Add-Line ("  TLS_OK: {0,-15} | TCP={1,3}ms | TLS={2,3}ms | {3} | {4}" -f $g.Ip, $g.TcpMs, $g.TlsMs, $g.Proto, $g.TraceStatus) "Yellow"
        $ReportData.cf_clean_ips += [ordered]@{ ip = $g.Ip; tcp_ms = $g.TcpMs; tls_ms = $g.TlsMs; proto = $g.Proto; colo = ""; status = $g.TraceStatus }
    }
}
if ($restrictedIps.Count -gt 0) {
    $rList = ($restrictedIps | Sort-Object TlsMs | Select-Object -First 6 | ForEach-Object { $_.Ip }) -join ", "
    Add-Line "  SKIP (Error 1034 Edge IP Restricted): $rList" "Yellow"
}

$matrixCandidate = if ($topUsable.Count -gt 0) { $topUsable[0] } elseif ($otherTlsIps.Count -gt 0) { ($otherTlsIps | Sort-Object TlsMs | Select-Object -First 1) } else { $null }
if ($matrixCandidate) {
    $testIp = $matrixCandidate.Ip
    Add-Line "  Port matrix on $testIp ($sniHost):"
    $tlsPorts = @(443, 2053, 2083, 2087, 2096, 8443)
    $tlsSummary = @()
    $tlsMatrixObj = [ordered]@{}
    foreach ($pt in $tlsPorts) {
        $pr = Test-TlsHandshake -Ip $testIp -Port $pt -Sni $sniHost -TimeoutMs 1500
        $tlsSummary += if ($pr.Ok) { "${pt}=OK($($pr.TlsMs)ms)" } else { "${pt}=FAIL" }
        $tlsMatrixObj["$pt"] = if ($pr.Ok) { $pr.TlsMs } else { $null }
    }
    Add-Line "    TLS Ports : $($tlsSummary -join ' | ')"
    $httpPorts = @(80, 8080, 8880)
    $httpSummary = @()
    $httpMatrixObj = [ordered]@{}
    foreach ($pt in $httpPorts) {
        $pr = Test-TcpPort -HostOrIp $testIp -Port $pt -TimeoutMs 1200
        $httpSummary += if ($pr.Ok) { "${pt}=OK($($pr.Ms)ms)" } else { "${pt}=FAIL" }
        $httpMatrixObj["$pt"] = if ($pr.Ok) { $pr.Ms } else { $null }
    }
    Add-Line "    HTTP Ports: $($httpSummary -join ' | ')"
    $ReportData.cf_port_matrix = [ordered]@{ ip = $testIp; tls = $tlsMatrixObj; http = $httpMatrixObj }
}
Add-Line ""

# 7) Windscribe Reachability & Direct Speed Baseline
Add-Line "[7/7] Windscribe Reachability & Direct Speed Baseline" "Green"
foreach ($wh in @("windscribe.com", "api.windscribe.com", "res.windscribe.com")) {
    $wr = Test-TlsHandshake -Ip $wh -Port 443 -Sni $wh -TimeoutMs 2500
    $wStatus = if ($wr.Ok) { "TLS_OK ($($wr.TlsMs) ms)" } else { $wr.Err }
    $ReportData.windscribe_api += [ordered]@{ host = $wh; ok = $wr.Ok; tls_ms = $wr.TlsMs; err = $wr.Err }
    if ($wr.Ok) {
        Add-Line "  $($wh):443 -> $wStatus" "Cyan"
    } else {
        Add-Line "  $($wh):443 -> $wStatus" "Yellow"
    }
}

$wsList = New-Object System.Collections.Generic.List[object]
if ($WindscribeEndpoint) {
    $wsList.Add([PSCustomObject]@{ Kind = "PARAM"; Endpoint = $WindscribeEndpoint; Label = "param" }) | Out-Null
} elseif (-not $NoConfigScan) {
    $wsList = Find-ConfigEndpoints
}
if ($wsList.Count -gt 0) {
    Add-Line "  Detected config endpoints (keys NOT read): $($wsList.Count)"
    foreach ($item in $wsList) {
        $wsHost = $item.Endpoint
        $wsPort = 443
        if ($item.Endpoint -match '^([^:]+):(\d+)$') {
            $wsHost = $matches[1]
            $wsPort = [int]$matches[2]
        }
        $maskedEp = if ($wsHost -match '^\d+\.\d+\.\d+\.\d+$') { (Mask-IP $wsHost) + ":$wsPort" } else { "$wsHost`:$wsPort" }
        $wp = Test-IcmpPing -Target $wsHost -Count 3 -TimeoutMs 1200
        $wsPortTests = @()
        foreach ($pt in (@($wsPort, 443, 80, 1194) | Select-Object -Unique)) {
            $wt = Test-TcpPort -HostOrIp $wsHost -Port $pt -TimeoutMs 1500
            $wsPortTests += if ($wt.Ok) { "TCP/${pt}=OK($($wt.Ms)ms)" } else { "TCP/${pt}=FAIL" }
        }
        $ReportData.config_endpoints += [ordered]@{ kind = $item.Kind; endpoint = $maskedEp; icmp_recv = $wp.Recv; loss_pct = $wp.LossPct; avg_ms = $wp.AvgMs; ports = $wsPortTests }
        Add-Line "  [$($item.Kind)] $maskedEp ($($item.Label)) -> ICMP $($wp.Recv)/$($wp.Sent) loss=$($wp.LossPct)% avg=$($wp.AvgMs)ms | $($wsPortTests -join ' | ')"
    }
} elseif ($NoConfigScan) {
    Add-Line "  Config endpoint scan: SKIPPED (-NoConfigScan)"
} else {
    Add-Line "  Auto-detected .conf/.ovpn endpoints: NONE (in script dir, Downloads, or Desktop)"
}

if (-not $SkipSpeedTest) {
    try {
        $dlBytes = 5000000
        $dlSw = [System.Diagnostics.Stopwatch]::StartNew()
        $wc = New-Object System.Net.WebClient
        $wc.Headers.Add("User-Agent", "Mozilla/5.0")
        $data = $wc.DownloadData("https://speed.cloudflare.com/__down?bytes=$dlBytes")
        $dlSw.Stop()
        $dlMbps = [Math]::Round((($data.Length * 8) / $dlSw.Elapsed.TotalSeconds) / 1000000, 2)
        $ReportData.speed.download_mbps = $dlMbps
        Add-Line "  CF Direct Download (5MB): $dlMbps Mbps ($($dlSw.ElapsedMilliseconds) ms)" "Cyan"
    } catch {
        Add-Line "  CF Direct Download: FAILED" "Yellow"
    }
    try {
        $ulBytes = 2000000
        $payload = New-Object byte[] $ulBytes
        $ulSw = [System.Diagnostics.Stopwatch]::StartNew()
        $req = [System.Net.HttpWebRequest]::Create("https://speed.cloudflare.com/__up")
        $req.Method = "POST"
        $req.Timeout = 15000
        $req.ReadWriteTimeout = 15000
        $req.ContentLength = $ulBytes
        $req.ContentType = "application/octet-stream"
        $stream = $req.GetRequestStream()
        $stream.Write($payload, 0, $ulBytes)
        $stream.Close()
        $resp = $req.GetResponse()
        $resp.Close()
        $ulSw.Stop()
        $ulMbps = [Math]::Round((($ulBytes * 8) / $ulSw.Elapsed.TotalSeconds) / 1000000, 2)
        $ReportData.speed.upload_mbps = $ulMbps
        Add-Line "  CF Direct Upload (2MB):   $ulMbps Mbps ($($ulSw.ElapsedMilliseconds) ms)" "Cyan"
    } catch {
        Add-Line "  CF Direct Upload: FAILED" "Yellow"
    }
} else {
    Add-Line "  Speed test: SKIPPED (-SkipSpeedTest)"
}

$curlCmd = Get-Command curl.exe -ErrorAction SilentlyContinue
if ($curlCmd) {
    $ver = (& curl.exe --version 2>$null | Out-String)
    if ($ver -match 'HTTP3|http3') {
        $h3 = (& curl.exe -s --http3-only --max-time 4 "https://cloudflare.com/cdn-cgi/trace" 2>$null | Out-String)
        if ($h3 -match 'colo=([A-Z]+)') {
            $ReportData.http3_status = "OK($($matches[1]))"
            Add-Line "  HTTP/3 (QUIC UDP 443) to cloudflare.com -> OK (colo=$($matches[1]))" "Cyan"
        } else {
            $ReportData.http3_status = "BLOCKED"
            Add-Line "  HTTP/3 (QUIC UDP 443) to cloudflare.com -> FAILED/BLOCKED" "Yellow"
        }
    } else {
        $ReportData.http3_status = "UNSUPPORTED"
        Add-Line "  HTTP/3 curl test: curl.exe lacks HTTP/3 support (skipped)"
    }
}

# Summary block for non-technical users
Add-Line ""
Add-Line "=== QUICK SUMMARY ===" "Cyan"
if ($bestMtu -gt 0) {
    Add-Line "  Path MTU        : $bestMtu (use WG MTU <= $($ReportData.recommended_mtu.single_wg), Nested <= $($ReportData.recommended_mtu.nested_wg))"
} else {
    Add-Line "  Path MTU        : Unknown (ICMP blocked) - safe default MTU is 1280"
}
$dnsPoisonSummary = if ($poisonedCount -gt 0) { "YES ($poisonedCount host(s) returned 10.10.34.x)" } else { "Not detected on tested hosts" }
$udpSummary = if ($udpOkAny) { "OPEN (STUN replied)" } else { "BLOCKED or filtered" }
Add-Line "  DNS Poisoning   : $dnsPoisonSummary"
Add-Line "  Outbound UDP    : $udpSummary"
if ($topUsable.Count -gt 0) {
    $top3 = ($topUsable | Select-Object -First 3 | ForEach-Object { "$($_.Ip) ($($_.TlsMs)ms)" }) -join ", "
    Add-Line "  Top Clean IPs   : $top3" "Cyan"
} else {
    Add-Line "  Top Clean IPs   : None verified (all timed out or returned 1034)" "Yellow"
}
if ($bestMasqueH2) {
    $h2Note = if ($bestMasqueH2.TlsOk) { "TLS_OK" } else { "TCP_OK / TLS_FAIL" }
    Add-Line "  Best MASQUE-H2  : $($bestMasqueH2.Ip) (loss=$($bestMasqueH2.LossPct)%, avg=$($bestMasqueH2.AvgMs)ms, $h2Note)"
}
if ($bestWarpWg) {
    Add-Line "  Best WARP WG    : $($bestWarpWg.Ip) (loss=$($bestWarpWg.LossPct)%, avg=$($bestWarpWg.AvgMs)ms)"
}
if ($null -ne $ReportData.speed.download_mbps -or $null -ne $ReportData.speed.upload_mbps) {
    $dlS = if ($null -ne $ReportData.speed.download_mbps) { "$($ReportData.speed.download_mbps) Mbps" } else { "FAIL" }
    $ulS = if ($null -ne $ReportData.speed.upload_mbps) { "$($ReportData.speed.upload_mbps) Mbps" } else { "FAIL" }
    Add-Line "  Direct Speed    : Download $dlS | Upload $ulS"
}
Add-Line "=== END OF REPORT ===" "Cyan"

$ReportText = ($Lines -join "`r`n")
Write-Utf8NoBom -Path $ReportPath -Content $ReportText
if ($Json) {
    $JsonText = $ReportData | ConvertTo-Json -Depth 6
    Write-Utf8NoBom -Path $JsonReportPath -Content $JsonText
}

try {
    Set-Clipboard -Value $ReportText
    Write-Host ""
    Write-Host "Report COPIED TO CLIPBOARD! Just press Ctrl+V anywhere to paste." -ForegroundColor Green
} catch {
    Write-Host ""
    Write-Host "Saved report to: $ReportPath" -ForegroundColor Green
}
Write-Host "Text report saved at: $ReportPath" -ForegroundColor Green
if ($Json) {
    Write-Host "JSON report saved at: $JsonReportPath" -ForegroundColor Green
}
if (-not $Force) {
    Read-Host "Press Enter to close"
}
