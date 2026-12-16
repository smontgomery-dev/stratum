# Install Stratum with Docker Desktop on Windows.
#
#   irm https://raw.githubusercontent.com/smontgomery-dev/stratum/main/install.ps1 | iex
#
# Options come from environment variables set first in the same window:
#   $env:STRATUM_DB = 'sqlite'     SQLite instead of bundled PostgreSQL
#   $env:STRATUM_DB = 'external'   Your own PostgreSQL. Prompts for the URL
#   $env:STRATUM_NETWORKS = '10.20.0.0/16'
#   $env:STRATUM_DIR = 'D:\stratum'   Default: $HOME\stratum
#   $env:STRATUM_BRANCH = 'main'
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

    Step 'Checking Docker'
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) { Fail 'Install Git first: winget install Git.Git' }
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Fail 'Install Docker Desktop first: https://docs.docker.com/desktop/setup/install/windows-install/' }
    docker info *> $null
    if ($LASTEXITCODE -ne 0) { Fail 'Docker Desktop is not running. Start it and try again' }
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
            $password = Hex 24
            $lines = @(
                "# Stratum settings from install.ps1, $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')).",
                '# Keep this file private and back it up. It holds the database password',
                '# and STRATUM_KEY, which decrypts stored device credentials.',
                'COMPOSE_PROJECT_NAME=stratum',
                "COMPOSE_PROFILES=$(if ($database -eq 'postgres') { 'postgres' })",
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
        if (-not (Select-String -Path .env -Pattern '^MANAGEMENT_CIDRS=.' -Quiet)) {
            Write-Host "Set MANAGEMENT_CIDRS in $dir\.env before adding switches, then run: docker compose up -d"
        }
    } finally {
        Pop-Location
    }
}
