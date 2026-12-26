# Install Stratum with Docker Desktop on Windows. Installs Git and Docker Desktop
# with winget when they are missing.
#
#   irm https://raw.githubusercontent.com/smontgomery-dev/stratum/main/install.ps1 | iex
#
# Options come from environment variables set first in the same window:
#   $env:STRATUM_DB = 'sqlite'     SQLite instead of bundled PostgreSQL
#   $env:STRATUM_DB = 'postgres'   Keep the data on this computer (bundled PostgreSQL)
#   $env:STRATUM_DB = 'external'   Your own PostgreSQL server. Asks for the connection
#                                  and tests it. Without STRATUM_DB it asks which
#   $env:STRATUM_NETWORKS = '10.20.0.0/16'
#   $env:STRATUM_DIR = 'D:\stratum'   Default: $HOME\stratum
#   $env:STRATUM_BRANCH = 'main'
#   $env:STRATUM_HUB = 'stratum.example.net'   Let remote sites connect on TCP 443
#   $env:STRATUM_TUNNEL = 'stratum.example.net' Publish at https://... through Cloudflare
#                                               Tunnel; sites use it too. The token comes
#                                               from $env:CLOUDFLARE_TUNNEL_TOKEN or a prompt
#   $env:STRATUM_CONNECTOR_HOST = 'connect.example.net'  With STRATUM_TUNNEL: sites get their
#                                               own hostname and port (8001) instead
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
    $databaseSet = [bool]$env:STRATUM_DB
    if ($database -notin 'postgres', 'sqlite', 'external') { Fail "STRATUM_DB must be postgres, sqlite or external" }

    $hub = $env:STRATUM_HUB
    if ($hub -and $hub -notmatch '^[A-Za-z0-9.-]+$') { Fail 'STRATUM_HUB takes a DNS name or IPv4 address, without https:// or a port' }

    $tunnel = ($env:STRATUM_TUNNEL -replace '^https://', '') -replace '/.*$', ''
    if ($tunnel -and $tunnel -notmatch '^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$') { Fail 'STRATUM_TUNNEL takes a DNS name such as stratum.example.net' }
    $sites = ($env:STRATUM_CONNECTOR_HOST -replace '^https://', '') -replace '/.*$', ''
    if ($sites -and $sites -notmatch '^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$') { Fail 'STRATUM_CONNECTOR_HOST takes a DNS name such as connect.example.net' }
    if ($sites -and -not $tunnel) { Fail 'STRATUM_CONNECTOR_HOST needs STRATUM_TUNNEL for the dashboard' }
    if (-not $sites) { $sites = $tunnel }
    if ($tunnel) { $hub = $sites }

    function Set-Setting($name, $value) {
        $path = Join-Path $dir '.env'
        $lines = @([IO.File]::ReadAllText($path).TrimEnd("`n").Split("`n") | Where-Object { -not $_.StartsWith("$name=") }) + "$name=$value"
        [IO.File]::WriteAllText($path, ($lines -join "`n") + "`n", (New-Object Text.UTF8Encoding $false))
    }

    # Asks for an external PostgreSQL server and returns its URL.
    function Read-Database {
        Write-Host 'Use an empty database and a user that owns it. To create them on the server:'
        Write-Host "  CREATE ROLE stratum LOGIN PASSWORD 'choose-one';"
        Write-Host '  CREATE DATABASE stratum OWNER stratum;'
        Write-Host 'For a server on this computer, enter host.docker.internal.'
        do { $server = Read-Host 'Server name or IP address' } until ($server -match '^[A-Za-z0-9.-]+$' -and $server -notmatch '^(localhost|127\.)')
        do { $port = Read-Host 'Port (Enter for 5432)'; if (-not $port) { $port = '5432' } } until ($port -match '^[0-9]{1,5}$')
        do { $name = Read-Host 'Database (Enter for stratum)'; if (-not $name) { $name = 'stratum' } } until ($name -match '^[A-Za-z0-9_.-]+$')
        do { $user = Read-Host 'User (Enter for stratum)'; if (-not $user) { $user = 'stratum' } } until ($user -match '^[A-Za-z0-9_.-]+$')
        $secure = Read-Host 'Password (hidden)' -AsSecureString
        $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
        # Every byte as %XX, so any password is safe in a URL and in .env.
        $coded = -join ([Text.Encoding]::UTF8.GetBytes($plain) | ForEach-Object { '%' + $_.ToString('x2') })
        Write-Host 'The connection is encrypted. To also verify a certificate, use Settings > Database later.'
        "postgresql+psycopg://${user}:$coded@${server}:$port/$name`?sslmode=require"
    }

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
            if ($hub -and -not $tunnel) {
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
            if (-not $databaseSet) {
                Write-Host 'Where should Stratum keep its data?'
                Write-Host '  1  On this computer. Nothing else to set up. You can move it to an external'
                Write-Host '     server later, from Settings > Database, while Stratum keeps running.'
                Write-Host '  2  On an external PostgreSQL server. Stratum tests the connection and'
                Write-Host '     creates its tables.'
                do { $pick = Read-Host 'Choose 1 or 2 (Enter for 1)' } until ($pick -in '', '1', '2')
                if ($pick -eq '2') { $database = 'external' }
            }
            if ($database -eq 'external') { $url = Read-Database }
            $networks = $env:STRATUM_NETWORKS
            if ($null -eq $networks) { $networks = Read-Host 'Management networks Stratum may poll, such as 10.20.0.0/16 (Enter to set later)' }
            $networks = $networks -replace '\s', ''
            if ($networks -match '[^0-9./,]') { Fail 'Networks must be IPv4 CIDRs separated by commas' }
            if ($null -eq $hub) {
                Write-Host 'Remote sites can run a small Stratum Sensor that dials this computer on TCP 443.'
                $hub = Read-Host 'Address sites use to reach it, such as stratum.example.net (Enter to skip)'
                if ($hub -and $hub -notmatch '^[A-Za-z0-9.-]+$') { Fail 'Use a DNS name or IPv4 address, without https:// or a port' }
            }
            $profiles = @()
            if ($database -eq 'postgres') { $profiles += 'postgres' }
            if ($hub -and -not $tunnel) { $profiles += 'connectors' }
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

        if ($tunnel) {
            Step "Publishing through Cloudflare Tunnel at https://$tunnel"
            $token = $env:CLOUDFLARE_TUNNEL_TOKEN
            if (-not $token) {
                $line = Select-String -Path .env -Pattern "^CLOUDFLARE_TUNNEL_TOKEN='?([^']+)'?$" | Select-Object -Last 1
                if ($line) { $token = $line.Matches[0].Groups[1].Value }
            }
            if (-not $token) {
                Write-Host 'Create a tunnel in Cloudflare (Zero Trust > Networks > Tunnels), copy its token,'
                Write-Host "and give it the public hostname $tunnel with the service http://api:8000."
                if ($sites -ne $tunnel) { Write-Host "Add a second public hostname $sites with the service http://api:8001." }
                $secure = Read-Host 'Tunnel token (hidden)' -AsSecureString
                $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
            }
            $token = ($token.Trim() -split '\s+')[-1]
            if ($token -notmatch '^[A-Za-z0-9+/=_.-]+$') { Fail 'That does not look like a tunnel token' }
            Set-Setting 'CLOUDFLARE_TUNNEL_TOKEN' "'$token'"
            Set-Setting 'STRATUM_PUBLIC_URL' "https://$tunnel"
            Set-Setting 'CONNECTOR_HOST' $sites
            Set-Setting 'CONNECTOR_DEDICATED' $(if ($sites -ne $tunnel) { '1' } else { '0' })
            Set-Setting 'CONNECTOR_TUNNEL' '1'
            Set-Setting 'CONNECTOR_BIND' '127.0.0.1'
            $current = (Select-String -Path .env -Pattern '^COMPOSE_PROFILES=(.*)$' | Select-Object -Last 1).Matches[0].Groups[1].Value.Trim("'")
            $names = @($current.Split(',') | Where-Object { $_ -and $_ -ne 'tunnel' }) + 'tunnel'
            Set-Setting 'COMPOSE_PROFILES' ($names -join ',')
        }

        # An external database is tested before Stratum first starts on it.
        $line = Select-String -Path .env -Pattern "^DATABASE_URL='?postgres" | Select-Object -Last 1
        if ($line -and $line.Line -notmatch '@db:5432/' -and -not (docker compose ps -a -q api)) {
            Step 'Building Stratum (the first build takes a few minutes)'
            docker compose build api
            if ($LASTEXITCODE -ne 0) { Fail 'The build failed. Fix the problem above and run this again' }
            Step 'Testing the external database'
            while ($true) {
                docker compose run --rm --no-deps -T api python dbfailover.py check
                if ($LASTEXITCODE -eq 0) { break }
                Write-Host 'Stratum cannot use this database yet.'
                Write-Host '  1  Test again (after fixing the server)'
                Write-Host '  2  Enter the connection again'
                Write-Host '  3  Keep the data on this computer for now, and move it later'
                $pick = Read-Host 'Choose 1, 2 or 3 (Ctrl+C to stop)'
                if ($pick -eq '2') { Set-Setting 'DATABASE_URL' "'$(Read-Database)'" }
                if ($pick -eq '3') {
                    $password = Hex 24
                    Set-Setting 'POSTGRES_PASSWORD' "'$password'"
                    Set-Setting 'DATABASE_URL' "'postgresql+psycopg://stratum:$password@db:5432/stratum'"
                    $current = (Select-String -Path .env -Pattern '^COMPOSE_PROFILES=(.*)$' | Select-Object -Last 1).Matches[0].Groups[1].Value
                    Set-Setting 'COMPOSE_PROFILES' ((@('postgres') + @($current.Split(',') | Where-Object { $_ })) -join ',')
                    break
                }
            }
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
        if ($tunnel) {
            Write-Host "Open https://$tunnel and sign in. Accounts set up two-step sign-in first."
            Write-Host "Remote sites: copy the install command from Sites > Stratum Sensors. They connect to https://$sites."
        } else {
            Write-Host 'Open http://127.0.0.1:8000 and sign in.'
        }
        if ((-not $tunnel) -and (Select-String -Path .env -Pattern '^CONNECTOR_HOST=.' -Quiet)) {
            Write-Host 'Remote sites: allow TCP 443 to this computer, then copy the install command from Sites > Stratum Sensors.'
        }
        if (-not (Select-String -Path .env -Pattern '^MANAGEMENT_CIDRS=.' -Quiet)) {
            Write-Host "Set MANAGEMENT_CIDRS in $dir\.env before adding switches, then run: docker compose up -d"
        }
    } finally {
        Pop-Location
    }
}
