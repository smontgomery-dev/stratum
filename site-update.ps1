# Keeps the outer part of a Docker Desktop site connector current: its image, Compose
# file and these scripts. install.ps1 sets it up as a scheduled task of the person who
# installed it, because Docker Desktop runs only while that person is signed in.
#
#   powershell -ExecutionPolicy Bypass -File site-update.ps1 off       no automatic updates here
#   powershell -ExecutionPolicy Bypass -File site-update.ps1 on        automatic updates again
#   powershell -ExecutionPolicy Bypass -File site-update.ps1 remove    take the task away
#
# The same steps as site-update.sh, which explains them. outer_update.py in the
# installed image checks the two signatures before anything is built.
param([string]$Command = '')

$ErrorActionPreference = 'Continue'
$Dir = if ($env:STRATUM_SITE_DIR) { $env:STRATUM_SITE_DIR } else { Join-Path $env:ProgramData 'StratumSite' }
$State = if ($env:STRATUM_UPDATER_STATE) { $env:STRATUM_UPDATER_STATE } else { Join-Path $env:LOCALAPPDATA 'StratumSiteUpdater' }
$Image = 'stratum-site-connector'
$Volume = 'stratum-site_updates'
$Task = 'Stratum site connector update'
$Confirm = if ($env:STRATUM_UPDATER_CONFIRM) { [int]$env:STRATUM_UPDATER_CONFIRM } else { 600 }  # seconds the new version has to reach Stratum
$Every = if ($env:STRATUM_UPDATER_EVERY) { [int]$env:STRATUM_UPDATER_EVERY } else { 20 }
$Looks = 3
$Again = 21600
$Utf8 = New-Object Text.UTF8Encoding $false

function Now { [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }

# "state" is kept, "journal" is the update under way. Replaced in one step.
function Get-Kept($file) {
    $kept = @{}
    try {
        $read = [IO.File]::ReadAllText((Join-Path $State "$file.json")) | ConvertFrom-Json
        foreach ($item in $read.PSObject.Properties) { $kept[$item.Name] = $item.Value }
    } catch { }
    $kept
}
function Set-Kept($file, $values) {
    $kept = Get-Kept $file
    foreach ($name in $values.Keys) { $kept[$name] = $values[$name] }
    Save-Text (Join-Path $State "$file.json") ($kept | ConvertTo-Json -Compress)
}
function Save-Text($path, $text) {
    $stream = New-Object IO.FileStream "$path.new", 'Create'
    $bytes = $Utf8.GetBytes($text)
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Flush($true)
    $stream.Dispose()
    Move-Item "$path.new" $path -Force
}

function Show-State($word) {
    $kept = Get-Kept state
    $problem = [string]$kept.problem
    if ($word -eq 'off') { $problem = 'Automatic updates are turned off on this computer.' }
    $said = @{ at = Now; state = $word; problem = $problem; rejected = @(@($kept.rejected) | Where-Object { $_ }) }
    Save-Text (Join-Path $Dir 'updater/status.json') ($said | ConvertTo-Json -Compress)
}
function Show-Rest {
    if (Test-Path (Join-Path $State 'off')) { Show-State off }
    elseif ((Get-Kept state).problem) { Show-State refused }
    else { Show-State idle }
}

function Complete-Update($problem, $reject) {
    $version = (Get-Kept journal).version
    $kept = @(@((Get-Kept state).rejected) | Where-Object { $_ -and $_ -ne $version })
    if ($reject) { $kept += $version }
    $after = if ($problem -and -not $reject) { (Now) + $Again } else { 0 }
    Set-Kept state @{ rejected = $kept; problem = $problem; after = $after }
    Set-Kept journal @{ phase = 'done' }
    Write-Output "Update to ${version}: $(if ($problem) { $problem } else { 'confirmed' })"
}

function Copy-Files($from) {
    foreach ($file in Get-ChildItem -LiteralPath $from -File -Force) {
        Copy-Item -LiteralPath $file.FullName (Join-Path $Dir ".$($file.Name).new") -Force
        Move-Item (Join-Path $Dir ".$($file.Name).new") (Join-Path $Dir $file.Name) -Force
    }
}
function Start-Connector($log) {
    Push-Location $Dir
    try {
        docker compose -f compose.connector.yaml stop connector *> $null
        # The last word of the version before does not count for this one.
        docker run --rm --network none --user 0:0 -v "${Volume}:/state" $Image rm -f /state/hub-contact *> $null
        docker compose -f compose.connector.yaml up -d --force-recreate *> (Join-Path $State $log)
    } finally { Pop-Location }
    $LASTEXITCODE -eq 0
}
function Get-Connector {
    Push-Location $Dir
    try { [string](docker compose -f compose.connector.yaml ps -q connector 2>$null | Select-Object -First 1) } finally { Pop-Location }
}

# Whether the connector runs and Stratum answered it, since this start, just now.
function Test-Works {
    $id = Get-Connector
    if (-not $id) { return $false }
    $now = [string](docker inspect -f '{{.State.Running}} {{.RestartCount}} {{.State.StartedAt}}' $id 2>$null)
    if (-not $now.StartsWith('true ')) { return $false }
    if ($script:Seen -and $script:Seen -ne $now) { $script:Seen = $now; return $false }
    $script:Seen = $now
    # Both times by the container's clock.
    $times = @(docker exec $id stat -c %Y /proc/1 /state/hub-contact 2>$null)
    $clock = [string](docker exec $id date +%s 2>$null)
    if ($times.Count -ne 2 -or -not $clock) { return $false }
    ([long]$times[1] -ge [long]$times[0]) -and ([long]$times[1] -gt [long]$clock - 90)
}
function Wait-Confirmed($word) {
    $good = 0
    $script:Seen = ''
    for ($waited = 0; $waited -lt $Confirm; $waited += $Every) {
        if (Test-Works) { $good++; if ($good -ge $Looks) { return $true } } else { $good = 0 }
        Start-Sleep $Every
        Show-State $word
    }
    $false
}

function Resume-Update {
    while ($true) {
        $said = Get-Kept journal
        if ($said.phase -eq 'switching') {
            Show-State installing
            # The connector sees that word, takes no new work and finishes what it has.
            Start-Sleep $Every
            docker tag "${Image}:next" $Image
            $ready = $LASTEXITCODE -eq 0
            if ($ready) { Copy-Files (Join-Path $State 'next'); $ready = Start-Connector 'install.log' }
            if ($ready) { Set-Kept journal @{ phase = 'watching' } }
            else { Set-Kept journal @{ phase = 'restoring'; reason = 'The new version could not be started.' } }
        } elseif ($said.phase -eq 'watching') {
            Show-State watching
            if (Wait-Confirmed watching) { Complete-Update '' $false }
            else { Set-Kept journal @{ phase = 'restoring'; reason = 'It did not reach Stratum within 10 minutes.' } }
        } elseif ($said.phase -eq 'restoring') {
            Show-State restoring
            $tries = [int]$said.tries + 1
            Set-Kept journal @{ tries = $tries }
            docker tag "${Image}:previous" $Image
            $ready = $LASTEXITCODE -eq 0
            if ($ready) { Copy-Files (Join-Path $State 'previous'); $ready = Start-Connector 'back.log' }
            if ($ready) { Set-Kept journal @{ phase = 'checking' } }
            elseif ($tries -ge 3) { Complete-Update "$($said.reason) The earlier version could not be started: run install.ps1 by hand." $true }
            else { Start-Sleep $Every }
        } elseif ($said.phase -eq 'checking') {
            Show-State restoring
            if (Wait-Confirmed restoring) { Complete-Update $said.reason $true }
            else { Complete-Update 'Stratum could not be reached. The update is tried again.' $false }
        } else { break }
    }
    Remove-Item (Join-Path $State 'work'), (Join-Path $State 'runner.ps1') -Recurse -Force -ErrorAction SilentlyContinue
}

function Set-Refused($problem, $after = 0) {
    Set-Kept state @{ problem = $problem; after = $after }
    Write-Output "Update not taken: $problem"
}

function Find-Update {
    $kept = Get-Kept state
    if ((Now) -lt [long]$kept.after) { return }
    $id = Get-Connector
    if (-not $id) { return }
    $mark = [string](docker exec $id stat -c '%i.%Y.%s' /state/outer/offer.json 2>$null)
    if (-not $mark -or $mark -eq $kept.seen) { return }
    Set-Kept state @{ seen = $mark }
    $key = Join-Path $State 'server.pub'
    if (-not (Test-Path $key)) {
        $text = [string](docker run --rm --network none -v "${Volume}:/state:ro" $Image cat /state/release.pub 2>$null)
        if ($text -notmatch '^[A-Za-z0-9+/=]{40,100}$') { Set-Refused "The Stratum server's key is not known yet. It is tried again."; return }
        Save-Text $key $text
    }
    Show-State checking
    $work = Join-Path $State 'work'
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force $work | Out-Null
    $issued = [long]$kept.issued
    $answer = @{}
    docker run --rm --network none --read-only --cap-drop ALL --cap-add DAC_OVERRIDE --user 0:0 -v "${Volume}:/state:ro" -v "${work}:/out" -v "${key}:/server.pub:ro" $Image python -I /srv/outer_update.py take /state/outer /out --key /server.pub --issued $issued 2>$null |
        ForEach-Object { $name, $value = $_ -split '=', 2; $answer[$name] = $value }
    $version = [string]$answer.version
    $archive = Join-Path $work 'outer.tar.gz'
    if ($version -notmatch '^20\d\d\.\d{1,2}\.\d{1,2}\.\d{1,3}$' -or $answer.issued -notmatch '^\d+$' -or -not (Test-Path $archive)) {
        Set-Refused $(if ($answer.problem) { $answer.problem } else { 'The update could not be checked.' })
        return
    }
    if ($version -eq $answer.installed) { return }
    # Went back before: only again when an administrator asked, with a newer offer.
    if (@($kept.rejected) -contains $version -and ($answer.retry -ne '1' -or [long]$answer.issued -le $issued)) { return }
    $script:Seen = ''
    if (-not (Test-Works)) { Set-Refused 'The connector on this computer is not working yet.'; return }

    Show-State building
    $next = Join-Path $State 'next'
    $previous = Join-Path $State 'previous'
    Remove-Item $next, "$previous.new" -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force $next, "$previous.new" | Out-Null
    # -m: today's time on every file. The archive has none, and Docker does not read a
    # file again when its size and time are the ones it saw in the build before.
    tar -xmzf $archive -C $next
    if ($LASTEXITCODE -ne 0) { Set-Refused 'The update could not be unpacked.' ((Now) + $Again); return }
    docker build -q -t "${Image}:next" -f (Join-Path $next 'Dockerfile.connector') $next *> (Join-Path $State 'build.log')
    if ($LASTEXITCODE -ne 0) {
        Set-Refused 'The new image could not be built. Check that this computer reaches Docker Hub and PyPI, and its free space.' ((Now) + $Again)
        return
    }
    $built = [string](docker run --rm --network none "${Image}:next" python -c 'import connector_runtime, outer_update, outer_version; print(outer_version.DOCKER)' 2>$null)
    Set-Kept journal @{ version = $version }
    if ($built -ne $version) { Complete-Update 'The new image does not start.' $true; return }
    # What is needed to go back, complete before anything changes.
    foreach ($file in Get-ChildItem -LiteralPath $next -File -Force) {
        $old = Join-Path $Dir $file.Name
        if (Test-Path $old) { Copy-Item $old "$previous.new" }
    }
    Copy-Item (Join-Path $Dir 'site-update.ps1') (Join-Path $State 'runner.ps1') -Force
    Remove-Item $previous -Recurse -Force -ErrorAction SilentlyContinue
    Move-Item "$previous.new" $previous
    docker tag $Image "${Image}:previous"
    Set-Kept state @{ issued = [long]$answer.issued; problem = '' }
    Set-Kept journal @{ phase = 'switching'; reason = ''; tries = 0 }
    Write-Output "Installing $version"
    Resume-Update
}

function Invoke-Run {
    if (-not (Test-Path (Join-Path $Dir '.env')) -or -not (Test-Path (Join-Path $Dir 'compose.connector.yaml'))) { return }
    docker info *> $null
    if ($LASTEXITCODE -ne 0) { return }  # Docker Desktop is not running
    try { $lock = [IO.File]::Open((Join-Path $State 'lock'), 'OpenOrCreate', 'ReadWrite', 'None') } catch { return }
    try {
        $phase = (Get-Kept journal).phase
        if ($phase -and $phase -ne 'done') {
            $runner = Join-Path $State 'runner.ps1'
            # After a restart: the old version's script goes on, not the new one's.
            if ((Test-Path $runner) -and $PSCommandPath -ne $runner) {
                $lock.Dispose()
                & $runner run
                return
            }
            Resume-Update
        }
        if (-not (Test-Path (Join-Path $State 'off'))) { Find-Update }
        Show-Rest
    } finally { $lock.Dispose() }
}

function Install-Task {
    $script = Join-Path $Dir 'site-update.ps1'
    # conhost --headless: no window appears every five minutes.
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\conhost.exe" -Argument "--headless powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$script`" run"
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 4)
    $who = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $Task -Action $action -Trigger $trigger -Settings $settings -Principal $who -Force -ErrorAction Stop | Out-Null
}

if ($Command -ne 'remove') { New-Item -ItemType Directory -Force $State, (Join-Path $Dir 'updater') | Out-Null }
switch ($Command) {
    'run' { Invoke-Run }
    'install' { Install-Task }
    'off' { New-Item -ItemType File -Force (Join-Path $State 'off') | Out-Null; Show-State off; 'Automatic updates are off on this computer.' }
    'on' { Remove-Item (Join-Path $State 'off') -ErrorAction SilentlyContinue; 'Automatic updates are on.' }
    'remove' {
        Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
        Remove-Item $State -Recurse -Force -ErrorAction SilentlyContinue
        docker rmi "${Image}:previous" "${Image}:next" *> $null
    }
    default { 'Usage: site-update.ps1 run | install | off | on | remove'; exit 1 }
}
