# Install Stratum with Docker Desktop on Windows. Installs Git and Docker Desktop
# with winget when they are missing.
#
#   irm https://raw.githubusercontent.com/smontgomery-dev/stratum/main/install.ps1 | iex
#
# Options come from environment variables set first in the same window:
#   $env:STRATUM_DB = 'sqlite'     SQLite instead of bundled PostgreSQL
#   $env:STRATUM_DB = 'external'   Your own PostgreSQL. Prompts for the URL
#   $env:STRATUM_NETWORKS = '10.20.0.0/16'
#   $env:STRATUM_DIR = 'D:\stratum'   Default: $HOME\stratum
#   $env:STRATUM_BRANCH = 'main'
#   $env:STRATUM_HUB = 'stratum.example.net'   Let remote sites connect on TCP 443
#
# The in-app updater needs a Linux host, so it is not offered here.
# Running it again keeps the existing settings and data and restarts Stratum.

& {
    $ErrorActionPreference = 'Stop'
    function Step($text) { Write-Host "`n==> $text" -ForegroundColor Cyan }
    function Fail($text) { Write-Host "Error: $text" -ForegroundColor Red; throw $text }
    function Hex($bytes) {
        $buffer = New-Object byte[] $bytes
        [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buffer)
        -join ($buffer | ForEach-Object { $_.ToString('x2') })
    }
    function FernetKey {
        $buffer = New-Object byte[] 32
        [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buffer)
        [Convert]::ToBase64String($buffer).Replace('+', '-').Replace('/', '_')
    }

    $repo = if ($env:STRATUM_REPO_URL) { $env:STRATUM_REPO_URL } else { 'https://github.com/smontgomery-dev/stratum.git' }
    $branch = if ($env:STRATUM_BRANCH) { $env:STRATUM_BRANCH } else { 'main' }
    $dir = if ($env:STRATUM_DIR) { $env:STRATUM_DIR } else { Join-Path $HOME 'stratum' }
    $database = if ($env:STRATUM_DB) { $env:STRATUM_DB } else { 'postgres' }
    if ($database -notin 'postgres', 'sqlite', 'external') { Fail "STRATUM_DB must be postgres, sqlite or external" }

    $hub = $env:STRATUM_HUB
    if ($hub -and $hub -notmatch '^[A-Za-z0-9.-]+$') { Fail 'STRATUM_HUB takes a DNS name or IPv4 address, without https:// or a port' }

    function Refresh-Path {
        $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
    }
    function Install-Package($id, $name) {
        if (-not (Get-Command winget -ErrorAction SilentlyContinue)) { Fail "Install $name first" }
        Write-Host "Installing $name"
        winget install --id $id --exact --silent --accept-source-agreements --accept-package-agreements
        if ($LASTEXITCODE -ne 0) { Fail "Could not install $name. Install it, then run this again" }
        Refresh-Path
    }

    Step 'Checking Git and Docker'
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) { Install-Package 'Git.Git' 'Git' }
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        Install-Package 'Docker.DockerDesktop' 'Docker Desktop'
        if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
            Fail 'Docker Desktop is installed. Restart Windows (or sign out and in), open Docker Desktop once, then run this again'
        }
    }
    docker info *> $null
    if ($LASTEXITCODE -ne 0) {
        $desktop = Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'
        if (Test-Path $desktop) {
            Write-Host 'Starting Docker Desktop'
            Start-Process $desktop
            foreach ($i in 1..60) {
                Start-Sleep -Seconds 5
                docker info *> $null
                if ($LASTEXITCODE -eq 0) { break }
            }
        }
    }
    docker info *> $null
    if ($LASTEXITCODE -ne 0) { Fail 'Docker Desktop is not running. Open it, accept its terms, and run this again' }
    $version = (docker compose version --short) -replace '^v', ''
    if ([version]($version -replace '[^0-9.].*$', '') -lt [version]'2.20.2') { Fail "Docker Compose $version is too old. Update Docker Desktop" }
    Write-Host "Docker Compose $version"

    Step "Getting Stratum into $dir"
    if (Test-Path (Join-Path $dir '.git')) {
        Write-Host 'Using the existing checkout'
    } elseif ((Test-Path $dir) -and (Get-ChildItem $dir -Force | Select-Object -First 1)) {
        Fail "$dir exists and is not a Stratum checkout. Set `$env:STRATUM_DIR to another folder"
    } else {
        git clone --quiet --branch $branch $repo $dir
        if ($LASTEXITCODE -ne 0) { Fail "Could not clone $repo. For a private repository, clone it yourself and run install.ps1 from it" }
    }
    Push-Location $dir
    try {
        if (Test-Path .env) {
            Step 'Keeping the existing settings in .env'
            if ($hub) {
                $text = [IO.File]::ReadAllText((Join-Path $dir '.env'))
                $text = [regex]::Replace($text, '(?m)^CONNECTOR_HOST=.*\n?', '')
                $text = [regex]::Replace($text, '(?m)^COMPOSE_PROFILES=(.*)$', {
                    param($m)
                    $names = @($m.Groups[1].Value.Trim("'").Split(',') | Where-Object { $_ -and $_ -ne 'connectors' }) + 'connectors'
                    'COMPOSE_PROFILES=' + ($names -join ',')
                })
                $text = $text.TrimEnd("`n") + "`nCONNECTOR_HOST=$hub`n"
                [IO.File]::WriteAllText((Join-Path $dir '.env'), $text, (New-Object Text.UTF8Encoding $false))
                Write-Host "Remote sites will connect to $hub"
            }
        } else {
            Step 'Writing settings and secrets to .env'
            $url = ''
            if ($database -eq 'external') {
                Write-Host 'Enter the PostgreSQL URL, such as postgresql://stratum:PASSWORD@db.example.net:5432/stratum?sslmode=require'
                Write-Host 'Use an empty database. The host must be reachable from containers, so not localhost.'
                $secure = Read-Host 'PostgreSQL URL (hidden)' -AsSecureString
                $url = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
                if ($url -notmatch '^postgres(ql)?(\+psycopg)?://') { Fail 'The URL must start with postgresql://' }
                if ($url -match "['\r\n]") { Fail 'Percent-encode quotes in the URL' }
                $url = $url -replace '^postgres(ql)?://', 'postgresql+psycopg://'
            }
            $networks = $env:STRATUM_NETWORKS
            if ($null -eq $networks) { $networks = Read-Host 'Management networks Stratum may poll, such as 10.20.0.0/16 (Enter to set later)' }
            $networks = $networks -replace '\s', ''
            if ($networks -match '[^0-9./,]') { Fail 'Networks must be IPv4 CIDRs separated by commas' }
            if ($null -eq $hub) {
                Write-Host 'Remote sites can run a small connector that dials this computer on TCP 443.'
                $hub = Read-Host 'Address sites use to reach it, such as stratum.example.net (Enter to skip)'
                if ($hub -and $hub -notmatch '^[A-Za-z0-9.-]+$') { Fail 'Use a DNS name or IPv4 address, without https:// or a port' }
            }
            $profiles = @()
            if ($database -eq 'postgres') { $profiles += 'postgres' }
            if ($hub) { $profiles += 'connectors' }
            $password = Hex 24
            $lines = @(
                "# Stratum settings from install.ps1, $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')).",
                '# Keep this file private and back it up. It holds the database password',
                '# and STRATUM_KEY, which decrypts stored device credentials.',
                'COMPOSE_PROJECT_NAME=stratum',
                "COMPOSE_PROFILES=$($profiles -join ',')",
                "CONNECTOR_HOST=$hub",
                "STRATUM_UPDATE_BRANCH=$branch",
                "MANAGEMENT_CIDRS=$networks",
                "STRATUM_KEY='$(FernetKey)'"
            )
            switch ($database) {
                'postgres' { $lines += "POSTGRES_PASSWORD='$password'", "DATABASE_URL='postgresql+psycopg://stratum:$password@db:5432/stratum'" }
                'external' { $lines += "DATABASE_URL='$url'" }
                'sqlite' { $lines += 'DATABASE_URL=sqlite:////state/stratum.db' }
            }
            # UTF-8 without a byte order mark and with LF endings, as Compose expects.
            [IO.File]::WriteAllText((Join-Path $dir '.env'), ($lines -join "`n") + "`n", (New-Object Text.UTF8Encoding $false))
            # Only the current user may read it.
            icacls .env /inheritance:r /grant:r "$($env:USERNAME):(R,W)" *> $null
            Write-Host "Saved $dir\.env (readable only by you)"
        }

        Step 'Building and starting Stratum (the first build takes a few minutes)'
        docker compose up -d --build --wait --wait-timeout 300
        if ($LASTEXITCODE -ne 0) { Fail "Stratum did not become healthy. See: cd $dir; docker compose logs api" }

        docker compose exec -T api python -c "import db, sys; c = db.engine.connect(); sys.exit(0 if db.run(c, 'SELECT 1 FROM users LIMIT 1').first() else 1)" *> $null
        if ($LASTEXITCODE -eq 0) {
            Write-Host 'An account already exists. To add or reset one: docker compose exec api python db.py NAME admin'
        } else {
            Step 'Creating the first administrator, admin'
            docker compose exec api python db.py admin admin
        }

        Step 'Stratum is running'
        Write-Host 'Open http://127.0.0.1:8000 and sign in.'
        if (Select-String -Path .env -Pattern '^CONNECTOR_HOST=.' -Quiet) {
            Write-Host 'Remote sites: allow TCP 443 to this computer, then copy the install command from Sites > Connectors.'
        }
        if (-not (Select-String -Path .env -Pattern '^MANAGEMENT_CIDRS=.' -Quiet)) {
            Write-Host "Set MANAGEMENT_CIDRS in $dir\.env before adding switches, then run: docker compose up -d"
        }
    } finally {
        Pop-Location
    }
}
