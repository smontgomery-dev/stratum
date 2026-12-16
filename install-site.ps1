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
$Image = 'stratum-site-connector'
$Dir = if ($env:STRATUM_SITE_DIR) { $env:STRATUM_SITE_DIR } else { Join-Path $env:ProgramData 'StratumSite' }
$Secrets = Join-Path $Dir 'connector-secrets\site'

function Step($text) { Write-Host "`n==> $text" -ForegroundColor Cyan }
function Fail($text) { Write-Host "Error: $text" -ForegroundColor Red; exit 1 }

if (-not $Hub -and (Test-Path (Join-Path $Dir '.env'))) {
    $line = Select-String -Path (Join-Path $Dir '.env') -Pattern '^CONNECTOR_HOST=(.+)$' | Select-Object -Last 1
    if ($line) { $Hub = $line.Matches[0].Groups[1].Value }
}
if (-not $Hub) { Fail 'Copy the install command from Sites > Connectors in Stratum.' }
if ($Hub -notmatch '^[A-Za-z0-9.-]+$') { Fail "The hub address looks wrong: $Hub" }

Step 'Checking Docker Desktop'
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) { Fail 'Install Docker Desktop, then run the same command again.' }
    winget install -e --id Docker.DockerDesktop --accept-package-agreements --accept-source-agreements
    Write-Host 'Docker Desktop is installed. Restart Windows if asked, open Docker Desktop once, then run the same command again.'
    Write-Host 'If more than an hour has passed, create a new command in Sites > Connectors.'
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
        docker run --rm -e "CONNECTOR_HOST=$Hub" -e CONNECTOR_TLS=/site-tls -v "${Secrets}:/site-tls:ro" -v "${scratch}:/out" $Image python connector_enroll.py fetch /out install.ps1 bundle.tar.gz
        if ($LASTEXITCODE -ne 0) { Fail 'Could not reach the hub over mutual TLS.' }
        Copy-Item (Join-Path $scratch 'install.ps1') (Join-Path $Dir 'install.ps1') -Force
        Copy-Item (Join-Path $scratch 'bundle.tar.gz') (Join-Path $Dir '.bundle.tar.gz') -Force
        $env:STRATUM_SITE_FRESH = '1'
        & powershell -ExecutionPolicy Bypass -File (Join-Path $Dir 'install.ps1') $Hub
        exit $LASTEXITCODE
    }

    Step 'Downloading the connector'
    $bundle = Join-Path $scratch 'bundle.tar.gz'
    if ($env:STRATUM_SITE_FRESH -and (Test-Path (Join-Path $Dir '.bundle.tar.gz'))) {
        Move-Item (Join-Path $Dir '.bundle.tar.gz') $bundle -Force
    } else {
        if (-not $Token) { Fail 'Create a new install command in Sites > Connectors.' }
        $code = $Token.Substring(0, $Token.LastIndexOf('.'))
        curl.exe -fsSk --pinnedpubkey $HubPin -H "X-Stratum-Pair: $code" -o $bundle "https://$Hub/stratum/site/bundle.tar.gz"
        if ($LASTEXITCODE -ne 0) { Fail "Could not download from $Hub on TCP 443. Check the address and the firewall." }
    }
    if ((Get-FileHash $bundle -Algorithm SHA256).Hash -ne $BundleSha256) { Fail 'The download did not match. Nothing was changed.' }
    tar.exe -xzf $bundle -C $Dir
    if ($LASTEXITCODE -ne 0) { Fail 'Could not unpack the connector.' }
    if ($PSCommandPath -and ($PSCommandPath -ne (Join-Path $Dir 'install.ps1'))) {
        Copy-Item $PSCommandPath (Join-Path $Dir 'install.ps1') -Force
    }

    Step 'Building the connector image'
    docker build -q -t $Image -f Dockerfile.connector . | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail 'The image did not build. Check the internet connection for Python packages.' }

    if (-not $paired) {
        Step "Pairing with $Hub"
        if (-not $Token) { Fail 'Create a new install command in Sites > Connectors.' }
        $env:STRATUM_TOKEN = $Token
        try {
            docker run --rm -e STRATUM_TOKEN -e "CONNECTOR_HOST=$Hub" -e CONNECTOR_TLS=/site-tls -v "${Secrets}:/site-tls" $Image python connector_enroll.py
            if ($LASTEXITCODE -ne 0) { Fail 'Pairing failed. Create a new command in Sites > Connectors.' }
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
        [IO.File]::WriteAllText((Join-Path $Dir '.env'), $text, (New-Object Text.UTF8Encoding $false))
    }

    Step 'Starting the connector'
    docker compose -f compose.connector.yaml up -d --force-recreate
    if ($LASTEXITCODE -ne 0) { Fail 'The connector did not start. See: docker compose -f compose.connector.yaml logs connector' }
    Write-Host ''
    Write-Host "The site connector is running and dials $Hub on TCP 443."
    Write-Host 'In Stratum, Sites > Connectors shows it as Connected within a minute.'
    Write-Host 'Turn on "Start Docker Desktop when you sign in" so it comes back after a restart.'
    Write-Host "Folder: $Dir"
} finally {
    Remove-Item $scratch -Recurse -Force -ErrorAction SilentlyContinue
}
