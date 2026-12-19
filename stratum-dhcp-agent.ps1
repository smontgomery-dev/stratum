<#
.SYNOPSIS
  Stratum DHCP/DNS agent for Windows Server. Version 1.0.0.

.DESCRIPTION
  Reads this server's DHCP leases (with the vendor and user class each client
  sent, from the DHCP audit log) and its DNS A records, and reports them to
  Stratum so the Clients page shows every client's IP address, host name and
  likely device type. It only reads; it never changes DHCP or DNS.

  Two ways to report (pick one when installing):
    -Hub https://stratum.example.com   HTTPS straight to Stratum (TLS 1.2+),
                                       authenticated with this server's token.
    -Connector 10.0.0.20               Syslog over TLS (RFC 5425, TCP 6514) to the
                                       site connector. Stratum accepts it only from
                                       this server's registered address. The
                                       connector's certificate is pinned on first use
                                       (or give -ConnectorFingerprint).

  Install (elevated PowerShell, on the DHCP or DNS server):
    .\stratum-dhcp-agent.ps1 -Install -Hub https://stratum.example.com -Token sdhcp_...
    .\stratum-dhcp-agent.ps1 -Install -Connector 10.0.0.20
  Check:      .\stratum-dhcp-agent.ps1 -Test        (runs once and prints the result)
  Status:     .\stratum-dhcp-agent.ps1 -Status
  Uninstall:  .\stratum-dhcp-agent.ps1 -Uninstall

  Installing copies the script to %ProgramData%\Stratum\DhcpAgent (readable by
  SYSTEM and Administrators only), stores the token encrypted with DPAPI
  (machine scope) and adds the scheduled task "Stratum DHCP agent", which runs
  as SYSTEM every 2 minutes and at startup. Uses only Windows PowerShell 5.1 and
  the DhcpServer / DnsServer modules that come with those roles.
#>
[CmdletBinding()]
param(
    [switch]$Install,
    [switch]$Uninstall,
    [switch]$Test,
    [switch]$Status,
    [switch]$Run,
    [string]$Hub = '',
    [string]$Token = '',
    [string]$HubFingerprint = '',
    [string]$Connector = '',
    [int]$ConnectorPort = 6514,
    [string]$ConnectorFingerprint = '',
    [int]$Minutes = 2
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$AgentVersion = '1.0.0'
$TaskName = 'Stratum DHCP agent'
$Home_ = Join-Path $env:ProgramData 'Stratum\DhcpAgent'
$ConfigFile = Join-Path $Home_ 'agent.json'
$StateFile = Join-Path $Home_ 'state.json'
$LogFile = Join-Path $Home_ 'agent.log'
$Installed = Join-Path $Home_ 'stratum-dhcp-agent.ps1'
$FullEvery = 3600        # seconds between full lease reports (changes go every run)
$NamesEvery = 3600       # seconds between DNS name reports
$ChunkLeases = 35        # leases per syslog message (each message stays under 8 KiB)
$ChunkNames = 70

function Say($text, $color = 'Gray') { Write-Host $text -ForegroundColor $color }
function Fail($text) { Say "Error: $text" 'Red'; exit 1 }

function Write-Log($text) {
    try {
        if ((Test-Path $LogFile) -and (Get-Item $LogFile).Length -gt 1MB) {
            Move-Item $LogFile "$LogFile.1" -Force
        }
        $stamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        Add-Content -Path $LogFile -Value "$stamp $text" -Encoding UTF8
    } catch { }
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Certificate pinning for HTTPS and TLS syslog. Compiled once: PowerShell script
# blocks are not safe as .NET TLS callbacks.
if (-not ('StratumPin' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
public static class StratumPin {
    public static string Expected = "";
    public static string Seen = "";
    public static bool TrustOnFirstUse = false;
    public static string Sha256(X509Certificate cert) {
        using (var sha = SHA256.Create()) {
            return BitConverter.ToString(sha.ComputeHash(cert.GetRawCertData())).Replace("-", "").ToLowerInvariant();
        }
    }
    public static bool Check(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
        if (cert == null) return false;
        Seen = Sha256(cert);
        if (Expected.Length > 0) return String.Equals(Seen, Expected, StringComparison.OrdinalIgnoreCase);
        if (TrustOnFirstUse) return true;
        return errors == SslPolicyErrors.None;
    }
    public static RemoteCertificateValidationCallback Callback() { return new RemoteCertificateValidationCallback(Check); }
}
'@
}

function Protect-Text([string]$text) {
    Add-Type -AssemblyName System.Security
    $bytes = [Text.Encoding]::UTF8.GetBytes($text)
    $sealed = [Security.Cryptography.ProtectedData]::Protect($bytes, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
    return [Convert]::ToBase64String($sealed)
}

function Unprotect-Text([string]$text) {
    Add-Type -AssemblyName System.Security
    $bytes = [Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($text), $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
    return [Text.Encoding]::UTF8.GetString($bytes)
}

function Lock-Folder($path) {
    # SYSTEM and Administrators only: the folder holds the encrypted token.
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $who = (New-Object Security.Principal.SecurityIdentifier $sid)
        $rule = New-Object Security.AccessControl.FileSystemAccessRule($who, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -Path $path -AclObject $acl
}

function Read-Json($path) {
    if (-not (Test-Path $path)) { return $null }
    try { return Get-Content $path -Raw -Encoding UTF8 | ConvertFrom-Json } catch { return $null }
}

function Save-Json($path, $value) {
    $value | ConvertTo-Json -Depth 6 -Compress | Set-Content -Path $path -Encoding UTF8
}

function Get-Config {
    $config = Read-Json $ConfigFile
    if (-not $config) { Fail "The agent is not installed. Run it with -Install (see the top of this script)." }
    return $config
}

# ------------------------------------------------------------------ collect

function Get-Leases {
    $result = @{ scopes = @(); leases = @(); problem = $null }
    if (-not (Get-Module -ListAvailable -Name DhcpServer)) { return $result }
    Import-Module DhcpServer -ErrorAction Stop
    $classes = Get-ClientClasses
    try {
        $scopes = @(Get-DhcpServerv4Scope)
    } catch {
        $result.problem = "Could not read DHCP scopes: $($_.Exception.Message)"
        return $result
    }
    $leases = New-Object System.Collections.ArrayList
    foreach ($scope in $scopes) {
        $result.scopes += $scope.ScopeId.IPAddressToString
        try {
            foreach ($lease in @(Get-DhcpServerv4Lease -ScopeId $scope.ScopeId)) {
                $mac = ($lease.ClientId -replace '[^0-9A-Fa-f]', '').ToLower()
                if ($mac.Length -ne 12) { continue }  # non-Ethernet client ids
                $expires = $null
                if ($lease.LeaseExpiryTime) {
                    $expires = [int64](([DateTimeOffset]$lease.LeaseExpiryTime).ToUnixTimeSeconds())
                }
                $class = $classes[$mac]
                [void]$leases.Add([ordered]@{
                    ip = $lease.IPAddress.IPAddressToString
                    mac = $mac
                    hostname = $lease.HostName
                    state = [string]$lease.AddressState
                    expires = $expires
                    scope = $scope.ScopeId.IPAddressToString
                    vendor_class = $(if ($class) { $class.vendor } else { $null })
                    user_class = $(if ($class) { $class.user } else { $null })
                })
            }
        } catch {
            $result.problem = "Could not read leases in scope $($scope.ScopeId): $($_.Exception.Message)"
        }
    }
    $result.leases = $leases
    return $result
}

# The DHCP audit log (on by default) records the vendor class (option 60) and
# user class (option 77) of each new lease and renewal. Columns since Windows
# Server 2012: ID,Date,Time,Description,IP Address,Host Name,MAC Address,User Name,
# TransactionID,QResult,Probationtime,CorrelationID,Dhcid,VendorClass(Hex),
# VendorClass(ASCII),UserClass(Hex),UserClass(ASCII),RelayAgentInformation,DnsRegError.
function Get-ClientClasses {
    $classes = @{}
    try {
        $folder = (Get-DhcpServerAuditLog).Path
    } catch {
        $folder = Join-Path $env:windir 'System32\dhcp'
    }
    $days = @((Get-Date).AddDays(-1), (Get-Date)) | ForEach-Object { $_.ToString('ddd', [Globalization.CultureInfo]::InvariantCulture) }
    foreach ($day in $days) {
        $path = Join-Path $folder "DhcpSrvLog-$day.log"
        if (-not (Test-Path $path)) { continue }
        try {
            # The DHCP service keeps the file open: share read and write.
            $stream = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
            $reader = New-Object IO.StreamReader($stream)
            while ($null -ne ($line = $reader.ReadLine())) {
                $f = $line.Split(',')
                if ($f.Length -lt 17 -or ($f[0] -ne '10' -and $f[0] -ne '11')) { continue }
                $mac = ($f[6] -replace '[^0-9A-Fa-f]', '').ToLower()
                if ($mac.Length -ne 12) { continue }
                $vendor = $f[14].Trim(); $user = $f[16].Trim()
                if ($vendor -or $user) { $classes[$mac] = @{ vendor = $vendor; user = $user } }
            }
            $reader.Close()
        } catch { }
    }
    return $classes
}

function Get-Names {
    $names = New-Object System.Collections.ArrayList
    if (-not (Get-Module -ListAvailable -Name DnsServer)) { return ,$names }
    Import-Module DnsServer -ErrorAction Stop
    $zones = @(Get-DnsServerZone | Where-Object {
        -not $_.IsReverseLookupZone -and -not $_.IsAutoCreated -and $_.ZoneType -eq 'Primary' -and
        $_.ZoneName -notmatch '^(_msdcs\.|TrustAnchors$)'
    })
    foreach ($zone in $zones) {
        try {
            foreach ($record in @(Get-DnsServerResourceRecord -ZoneName $zone.ZoneName -RRType A)) {
                $name = if ($record.HostName -eq '@') { $zone.ZoneName } else { "$($record.HostName).$($zone.ZoneName)" }
                [void]$names.Add([ordered]@{ name = $name; ip = $record.RecordData.IPv4Address.IPAddressToString })
                if ($names.Count -ge 50000) { return ,$names }
            }
        } catch { }
    }
    return ,$names
}

# ------------------------------------------------------------------ send

function Send-Https($config, $body) {
    try {
        # TLS 1.3 (12288) where this Windows supports it, else TLS 1.2.
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor 12288
    } catch {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    }
    $token = Unprotect-Text $config.token
    if ($config.hub_fingerprint) {
        [StratumPin]::Expected = ($config.hub_fingerprint -replace '[^0-9A-Fa-f]', '').ToLower()
        [Net.ServicePointManager]::ServerCertificateValidationCallback = [StratumPin]::Callback()
    }
    $uri = $config.hub.TrimEnd('/') + '/dhcp/report'
    $json = $body | ConvertTo-Json -Depth 5 -Compress
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
    try {
        return Invoke-RestMethod -Method Post -Uri $uri -Body $bytes -ContentType 'application/json' -TimeoutSec 60 -UseBasicParsing -Headers @{
            Authorization = "Bearer $token"
            'X-Stratum' = '1'
            'User-Agent' = "StratumDhcpAgent/$AgentVersion"
        }
    } catch {
        throw (Explain-HttpError $_ $config.hub)
    }
}

function Explain-HttpError($err, $hub) {
    $response = $null
    if ($err.Exception.PSObject.Properties['Response']) { $response = $err.Exception.Response }
    if ($response) {
        $code = [int]$response.StatusCode
        $detail = ''
        try {
            $reader = New-Object IO.StreamReader($response.GetResponseStream())
            $detail = ($reader.ReadToEnd() | ConvertFrom-Json).detail
        } catch {
            if ($err.ErrorDetails -and $err.ErrorDetails.Message) {
                try { $detail = ($err.ErrorDetails.Message | ConvertFrom-Json).detail } catch { }
            }
        }
        switch ($code) {
            401 { return "Stratum did not accept the token. In Stratum open Clients > DHCP and DNS servers, choose New token for this server and run -Install again with it." }
            403 { return "Stratum refused the request (403). If Stratum is behind Cloudflare Access, add a bypass for the path /dhcp/report, or report through the site connector with -Connector." }
            413 { return "The report was too large. Update this agent from Clients > DHCP and DNS servers." }
            429 { return "Too many failed attempts from this address. Wait a minute." }
            default { return "Stratum answered $code. $detail" }
        }
    }
    $inner = $err.Exception
    while ($inner.InnerException) { $inner = $inner.InnerException }
    if ($inner -is [Security.Authentication.AuthenticationException] -or $err.Exception.Message -match 'trust relationship|SSL/TLS') {
        $seen = [StratumPin]::Seen
        return "The certificate of $hub is not trusted by this server. If Stratum uses its own certificate, add -HubFingerprint $seen after checking it matches the one in your browser."
    }
    return "Could not reach $hub ($($inner.Message)). Check the address (use the one you open Stratum with), DNS and that outbound HTTPS (TCP 443) is allowed."
}

function Send-Syslog($config, $messages) {
    $client = New-Object Net.Sockets.TcpClient
    try {
        $wait = $client.BeginConnect($config.connector, [int]$config.connector_port, $null, $null)
        if (-not $wait.AsyncWaitHandle.WaitOne(10000)) { throw "Could not reach the site connector at $($config.connector):$($config.connector_port) within 10 seconds. Check the address and that TLS syslog (TCP 6514) is open on the connector." }
        $client.EndConnect($wait)
        [StratumPin]::Expected = [string]$config.connector_fingerprint
        [StratumPin]::TrustOnFirstUse = -not $config.connector_fingerprint
        $ssl = New-Object Net.Security.SslStream($client.GetStream(), $false, [StratumPin]::Callback())
        try {
            $ssl.AuthenticateAsClient($config.connector, $null, [Security.Authentication.SslProtocols]::Tls12, $false)
        } catch {
            throw "The site connector's certificate changed (expected $($config.connector_fingerprint), got $([StratumPin]::Seen)). If the connector was reinstalled, run -Install again to pin the new one."
        }
        if (-not $config.connector_fingerprint) {
            $config.connector_fingerprint = [StratumPin]::Seen
            Save-Json $ConfigFile $config
            Write-Log "Pinned the site connector's certificate $([StratumPin]::Seen)"
        }
        $host_ = ([string]$env:COMPUTERNAME -replace '[^\x21-\x7e]', '')
        if (-not $host_) { $host_ = '-' }  # RFC 5424 nil value
        foreach ($message in $messages) {
            $stamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
            $line = "<134>1 $stamp $host_ stratum-dhcp - report - " + ($message | ConvertTo-Json -Depth 5 -Compress)
            $bytes = [Text.Encoding]::UTF8.GetBytes($line)
            $frame = [Text.Encoding]::ASCII.GetBytes("$($bytes.Length) ")
            $ssl.Write($frame); $ssl.Write($bytes)
        }
        $ssl.Flush()
        $ssl.Close()
    } finally {
        $client.Close()
    }
}

function Split-Report($report) {
    # Several small messages, each well under the connector's 8 KiB limit.
    $messages = New-Object System.Collections.ArrayList
    $head = [ordered]@{ agent = $report.agent; scopes = @($report.scopes | Select-Object -First 100); problem = $report.problem }
    [void]$messages.Add($head)
    for ($i = 0; $i -lt $report.leases.Count; $i += $ChunkLeases) {
        [void]$messages.Add([ordered]@{ agent = $report.agent; leases = @($report.leases[$i..([Math]::Min($i + $ChunkLeases, $report.leases.Count) - 1)]) })
    }
    for ($i = 0; $i -lt $report.names.Count; $i += $ChunkNames) {
        [void]$messages.Add([ordered]@{ agent = $report.agent; names = @($report.names[$i..([Math]::Min($i + $ChunkNames, $report.names.Count) - 1)]) })
    }
    return $messages
}

function Invoke-Report([switch]$Verbose_) {
    $config = Get-Config
    $state = Read-Json $StateFile
    if (-not $state) { $state = [pscustomobject]@{ full = 0; names = 0; hashes = @{} } }
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $collected = Get-Leases
    $full = ($now - [int64]$state.full) -ge $FullEvery
    $previous = @{}
    if ($state.hashes) { $state.hashes.PSObject.Properties | ForEach-Object { $previous[$_.Name] = $_.Value } }
    $hashes = @{}
    $changed = New-Object System.Collections.ArrayList
    foreach ($lease in $collected.leases) {
        $text = ($lease | ConvertTo-Json -Compress) -replace '"expires":\d+,?', ''
        $hash = [Convert]::ToBase64String([Security.Cryptography.SHA1]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($text))).Substring(0, 10)
        $hashes[$lease.mac] = $hash
        if ($full -or $previous[$lease.mac] -ne $hash) { [void]$changed.Add($lease) }
    }
    $sendNames = ($now - [int64]$state.names) -ge $NamesEvery
    $names = @(if ($sendNames) { Get-Names })
    $report = [ordered]@{
        agent = $AgentVersion
        scopes = @($collected.scopes)
        leases = @($changed)
        names = @($names)
        problem = $collected.problem
    }
    if ($config.mode -eq 'https') {
        $answer = Send-Https $config $report
    } else {
        Send-Syslog $config (Split-Report $report)
        $answer = $null
    }
    Save-Json $StateFile ([ordered]@{ full = $(if ($full) { $now } else { $state.full }); names = $(if ($sendNames) { $now } else { $state.names }); hashes = $hashes })
    $summary = "Sent $($changed.Count) of $($collected.leases.Count) leases from $($collected.scopes.Count) scopes and $($names.Count) DNS names via $($config.mode)."
    if ($collected.problem) { $summary += " Problem: $($collected.problem)" }
    Write-Log $summary
    if ($Verbose_) {
        Say $summary 'Green'
        if ($answer) { Say "Stratum stored $($answer.leases) leases and $($answer.names) names." 'Green' }
        if (-not (Get-Module -ListAvailable -Name DhcpServer) -and -not (Get-Module -ListAvailable -Name DnsServer)) {
            Say 'Neither the DHCP Server nor the DNS Server role tools are installed here, so there is nothing to report.' 'Yellow'
        }
    }
}

# ------------------------------------------------------------------ install

function Install-Agent {
    if (-not (Test-Admin)) { Fail 'Run PowerShell as Administrator to install the agent.' }
    if (-not $Hub -and -not $Connector) { Fail 'Give -Hub https://<your Stratum address> with -Token, or -Connector <site connector IP>.' }
    if ($Hub -and $Connector) { Fail 'Choose one: -Hub or -Connector.' }
    if ($Hub) {
        if ($Hub -notmatch '^https://[^/\s]+') { Fail "-Hub must start with https:// (got '$Hub')." }
        if ($Token -notmatch '^sdhcp_[A-Za-z0-9_-]{20,}$') { Fail 'Copy the token from Clients > DHCP and DNS servers in Stratum (it starts with sdhcp_).' }
    }
    if (-not (Get-Module -ListAvailable -Name DhcpServer) -and -not (Get-Module -ListAvailable -Name DnsServer)) {
        Say 'Warning: the DHCP Server and DNS Server tools are not installed on this computer. Install the agent on the DHCP or DNS server itself.' 'Yellow'
    }
    New-Item -ItemType Directory -Force -Path $Home_ | Out-Null
    Lock-Folder $Home_
    $config = [ordered]@{
        mode = $(if ($Hub) { 'https' } else { 'syslog' })
        hub = $Hub.TrimEnd('/')
        token = $(if ($Token) { Protect-Text $Token } else { '' })
        hub_fingerprint = ($HubFingerprint -replace '[^0-9A-Fa-f]', '').ToLower()
        connector = $Connector
        connector_port = $ConnectorPort
        connector_fingerprint = ($ConnectorFingerprint -replace '[^0-9A-Fa-f]', '').ToLower()
    }
    Save-Json $ConfigFile $config
    Remove-Item $StateFile -ErrorAction SilentlyContinue
    if ($PSCommandPath -ne $Installed) { Copy-Item -Path $PSCommandPath -Destination $Installed -Force }
    Say 'Sending a first report...' 'Cyan'
    try { Invoke-Report -Verbose_ } catch { Fail $_.Exception.Message }
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Installed`" -Run"
    $every = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes ([Math]::Max(1, $Minutes)))
    $boot = New-ScheduledTaskTrigger -AtStartup
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger @($every, $boot) -Settings $settings -Principal $principal -Force | Out-Null
    Say "Installed. The task '$TaskName' reports every $Minutes minutes. Log: $LogFile" 'Green'
}

function Uninstall-Agent {
    if (-not (Test-Admin)) { Fail 'Run PowerShell as Administrator to uninstall the agent.' }
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    if (Test-Path $Home_) { Remove-Item -Recurse -Force $Home_ }
    Say 'Removed the scheduled task and the agent folder. Remove the server in Stratum to delete what it reported.' 'Green'
}

function Show-Status {
    $config = Get-Config
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    $info = if ($task) { Get-ScheduledTaskInfo -TaskName $TaskName } else { $null }
    Say "Agent $AgentVersion, reporting via $($config.mode) to $(if ($config.mode -eq 'https') { $config.hub } else { "$($config.connector):$($config.connector_port)" })"
    if ($info) { Say "Task: last run $($info.LastRunTime), result $($info.LastTaskResult), next $($info.NextRunTime)" } else { Say 'Task: not found. Run -Install again.' 'Yellow' }
    if (Test-Path $LogFile) { Get-Content $LogFile -Tail 5 }
}

if ($Install) { Install-Agent; exit 0 }
if ($Uninstall) { Uninstall-Agent; exit 0 }
if ($Status) { Show-Status; exit 0 }
if ($Test) { try { Invoke-Report -Verbose_ } catch { Fail $_.Exception.Message }; exit 0 }
if ($Run) {
    try { Invoke-Report } catch { Write-Log "Error: $($_.Exception.Message)"; exit 1 }
    exit 0
}
Get-Help $PSCommandPath -Detailed
