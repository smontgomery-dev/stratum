# Stratum site connector for Windows, with Docker Desktop.
#
# Your Stratum hub serves this script. Copy the one-line command from
# Sites > Connectors in the console. It checks this file's SHA-256 first.
#
#   install-site.ps1 HUB TOKEN     install and pair
#   install-site.ps1               rebuild with the hub's current version (run from the install folder)
#
# Installs Docker Desktop if it is missing, pairs with a key made on this
# computer, and starts the connector. It only dials out to the hub on TCP 443.
# For a Windows service without Docker, use the Stratum Site Connector MSI.
param([string]$Hub = '', [string]$Token = '')

$ErrorActionPreference = 'Stop'
$BundleSha256 = '@BUNDLE_SHA256@'
$HubPin = '@HUB_PIN@'
# The public key this Stratum server signs updates with.
$ReleaseKey = '@RELEASE_KEY@'
# tls: the hub answers on TCP 443 itself. tunnel: through Cloudflare Tunnel.
$Transport = '@TRANSPORT@'
$Image = 'stratum-site-connector'
$Dir = if ($env:STRATUM_SITE_DIR) { $env:STRATUM_SITE_DIR } else { Join-Path $env:ProgramData 'StratumSite' }
$Secrets = Join-Path $Dir 'connector-secrets\site'

function Step($text) { Write-Host "`n==> $text" -ForegroundColor Cyan }
function Fail($text) { Write-Host "Error: $text" -ForegroundColor Red; exit 1 }

if (-not $Hub -and (Test-Path (Join-Path $Dir '.env'))) {
    $line = Select-String -Path (Join-Path $Dir '.env') -Pattern '^CONNECTOR_HOST=(.+)$' | Select-Object -Last 1
    if ($line) { $Hub = $line.Matches[0].Groups[1].Value }
}
if (-not $Hub) { Fail 'Copy the install command from Sites > Stratum Sensors in Stratum.' }
# Optional Cloudflare Access service token: set $env:CF_ACCESS_CLIENT_ID and $env:CF_ACCESS_CLIENT_SECRET.
if (Test-Path (Join-Path $Dir '.env')) {
    foreach ($name in 'CF_ACCESS_CLIENT_ID', 'CF_ACCESS_CLIENT_SECRET') {
        $line = Select-String -Path (Join-Path $Dir '.env') -Pattern "^$name=(.+)$" | Select-Object -Last 1
        if ($line -and -not [Environment]::GetEnvironmentVariable($name)) { [Environment]::SetEnvironmentVariable($name, $line.Matches[0].Groups[1].Value) }
    }
}
if (("$env:CF_ACCESS_CLIENT_ID$env:CF_ACCESS_CLIENT_SECRET") -notmatch '^[A-Za-z0-9._-]*$') { Fail 'The Cloudflare Access token has unexpected characters.' }
if ($Hub -notmatch '^[A-Za-z0-9.-]+$') { Fail "The hub address looks wrong: $Hub" }

Step 'Checking Docker Desktop'
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) { Fail 'Install Docker Desktop, then run the same command again.' }
    winget install -e --id Docker.DockerDesktop --accept-package-agreements --accept-source-agreements
    Write-Host 'Docker Desktop is installed. Restart Windows if asked, open Docker Desktop once, then run the same command again.'
    Write-Host 'If more than an hour has passed, create a new command in Sites > Stratum Sensors.'
    exit 0
}
docker info *> $null
if ($LASTEXITCODE -ne 0) {
    $desktop = Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'
    if (Test-Path $desktop) { Start-Process $desktop }
    Write-Host 'Waiting for Docker Desktop to start...'
    foreach ($i in 1..60) { Start-Sleep 3; docker info *> $null; if ($LASTEXITCODE -eq 0) { break } }
    if ($LASTEXITCODE -ne 0) { Fail 'Docker Desktop is not running. Start it and run the same command again.' }
}

New-Item -ItemType Directory -Force -Path $Secrets, (Join-Path $Dir 'trust') | Out-Null
Set-Location $Dir
$paired = (Test-Path (Join-Path $Secrets 'cert.pem')) -and (Test-Path (Join-Path $Secrets 'key.pem'))
$scratch = Join-Path $env:TEMP ('stratum-site-' + [Guid]::NewGuid().ToString('n'))
New-Item -ItemType Directory -Path $scratch | Out-Null
try {
    if ($paired -and -not $Token -and -not $env:STRATUM_SITE_FRESH) {
        # Already paired: fetch the current files over mutual TLS, then run the newest script.
        Step "Getting the current version from $Hub"
        # The connector_enroll.py of an install from before 2026.12.24.7 calls itself
        # Python-urllib, which Cloudflare refuses. This gives it the connector's name.
        # No double quotes in it: Windows PowerShell would drop them.
        $Fetch = @(
            'import runpy, sys, urllib.request as web'
            'make = web.build_opener'
            'def named(*handlers):'
            '    opener = make(*handlers)'
            "    opener.addheaders = [('User-Agent', 'StratumConnector')]"
            '    return opener'
            'web.build_opener = named'
            'sys.argv = sys.argv[1:]'
            "runpy.run_path(sys.argv[0], run_name='__main__')"
        ) -join "`n"
        docker run --rm -e "CONNECTOR_HOST=$Hub" -e "CONNECTOR_TRANSPORT=$Transport" -e CF_ACCESS_CLIENT_ID -e CF_ACCESS_CLIENT_SECRET -e CONNECTOR_TLS=/site-tls -v "${Secrets}:/site-tls:ro" -v stratum-site_updates:/state:ro -v "${scratch}:/out" $Image python -c $Fetch connector_enroll.py fetch /out install.ps1 bundle.tar.gz
        if ($LASTEXITCODE -ne 0) { Fail 'Could not reach the hub. Check the address and that the site is still paired.' }
        Copy-Item (Join-Path $scratch 'install.ps1') (Join-Path $Dir 'install.ps1') -Force
        Copy-Item (Join-Path $scratch 'bundle.tar.gz') (Join-Path $Dir '.bundle.tar.gz') -Force
        $env:STRATUM_SITE_FRESH = '1'
        & powershell -ExecutionPolicy Bypass -File (Join-Path $Dir 'install.ps1') $Hub
        exit $LASTEXITCODE
    }

    # The updater and this script must not work at the same time. This run also clears
    # what the updater remembers of an update that went back.
    $updater = if ($env:STRATUM_UPDATER_STATE) { $env:STRATUM_UPDATER_STATE } else { Join-Path $env:LOCALAPPDATA 'StratumSiteUpdater' }
    New-Item -ItemType Directory -Force $updater, (Join-Path $Dir 'updater') | Out-Null
    foreach ($i in 1..720) {
        try { $lock = [IO.File]::Open((Join-Path $updater 'lock'), 'OpenOrCreate', 'ReadWrite', 'None'); break } catch {
            if ($i -eq 1) { Write-Host 'Waiting for an update that is being installed' }
            Start-Sleep 5
        }
    }
    if (-not $lock) { Fail 'An update is still being installed. Try again later.' }
    Remove-Item (Join-Path $updater 'journal.json'), (Join-Path $updater 'state.json'), (Join-Path $updater 'runner.ps1') -ErrorAction SilentlyContinue
    if ($ReleaseKey) { [IO.File]::WriteAllText((Join-Path $updater 'server.pub'), $ReleaseKey) }

    Step 'Downloading the Stratum Sensor'
    $bundle = Join-Path $scratch 'bundle.tar.gz'
    if ($env:STRATUM_SITE_FRESH -and (Test-Path (Join-Path $Dir '.bundle.tar.gz'))) {
        Move-Item (Join-Path $Dir '.bundle.tar.gz') $bundle -Force
    } else {
        if (-not $Token) { Fail 'Create a new install command in Sites > Stratum Sensors.' }
        $code = $Token.Substring(0, $Token.LastIndexOf('.'))
        if ($Transport -eq 'tunnel') {
            # Public certificate of the tunnel. The SHA-256 check below decides.
            $trust = @('-fsS')
            if ($env:CF_ACCESS_CLIENT_ID) { $trust += @('-H', "CF-Access-Client-Id: $env:CF_ACCESS_CLIENT_ID", '-H', "CF-Access-Client-Secret: $env:CF_ACCESS_CLIENT_SECRET") }
        } else {
            $trust = @('-fsSk', '--pinnedpubkey', $HubPin)
        }
        curl.exe @trust -H "X-Stratum-Pair: $code" -o $bundle "https://$Hub/stratum/site/bundle.tar.gz"
        if ($LASTEXITCODE -ne 0) { Fail "Could not download from $Hub on TCP 443. Check the address and the firewall." }
    }
    if ((Get-FileHash $bundle -Algorithm SHA256).Hash -ne $BundleSha256) { Fail 'The download did not match. Nothing was changed.' }
    # -m: today's time on every file. The archive has none, and Docker does not read a
    # file again when its size and time are the ones it saw in the build before.
    tar.exe -xmzf $bundle -C $Dir
    if ($LASTEXITCODE -ne 0) { Fail 'Could not unpack the Stratum Sensor.' }
    if ($PSCommandPath -and ($PSCommandPath -ne (Join-Path $Dir 'install.ps1'))) {
        Copy-Item $PSCommandPath (Join-Path $Dir 'install.ps1') -Force
    }

    Step 'Building the Stratum Sensor image'
    docker build -q -t $Image -f Dockerfile.connector . | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail 'The image did not build. Check the internet connection for Python packages.' }

    if (-not $paired) {
        Step "Pairing with $Hub"
        if (-not $Token) { Fail 'Create a new install command in Sites > Stratum Sensors.' }
        $env:STRATUM_TOKEN = $Token
        try {
            docker run --rm -e STRATUM_TOKEN -e "CONNECTOR_HOST=$Hub" -e "CONNECTOR_TRANSPORT=$Transport" -e CF_ACCESS_CLIENT_ID -e CF_ACCESS_CLIENT_SECRET -e CONNECTOR_TLS=/site-tls -v "${Secrets}:/site-tls" $Image python connector_enroll.py
            if ($LASTEXITCODE -ne 0) { Fail 'Pairing failed. Create a new command in Sites > Stratum Sensors.' }
        } finally {
            Remove-Item Env:STRATUM_TOKEN -ErrorAction SilentlyContinue
        }
        # Only this account and SYSTEM may read the site key.
        icacls $Secrets /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' *> $null
    }

    if (-not (Test-Path (Join-Path $Dir '.env'))) {
        $networks = ((Get-Content (Join-Path $Secrets 'networks') -Raw) -replace '\s', '')
        if (-not $networks) { Fail 'The hub sent no management networks for this site.' }
        $text = "# Stratum site connector, written by install.ps1.`nCONNECTOR_HOST=$Hub`nMANAGEMENT_CIDRS=$networks`n"
        if ($env:CF_ACCESS_CLIENT_ID) { $text += "CF_ACCESS_CLIENT_ID=$env:CF_ACCESS_CLIENT_ID`nCF_ACCESS_CLIENT_SECRET=$env:CF_ACCESS_CLIENT_SECRET`n" }
        [IO.File]::WriteAllText((Join-Path $Dir '.env'), $text, (New-Object Text.UTF8Encoding $false))
    }
    # Follow the hub's transport when it changes (for example after moving behind a tunnel).
    $envFile = Join-Path $Dir '.env'
    $lines = @(Get-Content $envFile | Where-Object { $_ -notmatch '^CONNECTOR_TRANSPORT=' }) + "CONNECTOR_TRANSPORT=$Transport"
    # Syslog and SNMP traps from this site's devices, forwarded to Stratum inside the hub link.
    if (-not ($lines -match '^INTAKE_UDP_PUBLISH=')) {
        foreach ($item in @(@('INTAKE_UDP_PUBLISH', 514, 'udp'), @('INTAKE_TLS_PUBLISH', 6514, 'tcp'), @('INTAKE_SNMP_PUBLISH', 162, 'udp'))) {
            $busy = if ($item[2] -eq 'udp') { Get-NetUDPEndpoint -LocalPort $item[1] -ErrorAction SilentlyContinue } else { Get-NetTCPConnection -State Listen -LocalPort $item[1] -ErrorAction SilentlyContinue }
            if ($busy) {
                Write-Host "Port $($item[1])/$($item[2]) is in use on this host. Free it, then set $($item[0])=0.0.0.0:$($item[1]) in $envFile"
                $lines += "$($item[0])=127.0.0.1:"
            } else {
                $lines += "$($item[0])=0.0.0.0:$($item[1])"
            }
        }
    }
    [IO.File]::WriteAllText($envFile, (($lines -join "`n") + "`n"), (New-Object Text.UTF8Encoding $false))

    Step 'Starting the Stratum Sensor'
    docker compose -f compose.connector.yaml up -d --force-recreate
    if ($LASTEXITCODE -ne 0) { Fail 'The Stratum Sensor did not start. See: docker compose -f compose.connector.yaml logs connector' }
    Write-Host ''
    Write-Host "The Stratum Sensor is running and dials $Hub on TCP 443."
    Write-Host 'In Stratum, Sites > Stratum Sensors shows it as Connected within a minute.'
    Write-Host 'Turn on "Start Docker Desktop when you sign in" so it comes back after a restart.'
    try {
        & (Join-Path $Dir 'site-update.ps1') install
        Write-Host 'Its image updates itself with Stratum while you are signed in.'
    } catch { Write-Host 'The scheduled task for automatic updates could not be made. Run this script again to update the image.' }
    Write-Host "Folder: $Dir"
} finally {
    if ($lock) { $lock.Dispose() }
    Remove-Item $scratch -Recurse -Force -ErrorAction SilentlyContinue
}
