<#
.SYNOPSIS
    Proxy overhead: direct vs proxied, per policy action, plain TCP and TLS.

.DESCRIPTION
    Runs everything inside Docker's Linux VM. redis-benchmark, the proxy and the upstream
    share one container network namespace, so all traffic is Linux loopback. Nothing crosses
    Docker Desktop's Windows/Linux network boundary, which costs milliseconds per request
    and would hide the proxy (see bench/results/phase1-baseline.md).

    Upstreams: redis:7 without persistence, and the blobasaur image from docker-compose.yml.
    For each one, the script
      - starts two proxies with the shipped config/policy.toml, one plain and one with TLS,
      - writes every key once, so the measured runs never create a subject key,
      - checks that each scenario does what its name says,
      - runs every cell once per round, for 5 rounds, so heat and background load affect
        all cells alike.

    It only uses its own containers, keys, certificate and passwords, and removes them at the
    end. It needs Docker and nothing else; don't use the machine while it runs.

.EXAMPLE
    .\bench\overhead.ps1
    .\bench\overhead.ps1 -Rounds 1 -Seconds 1 -Output $env:TEMP\trial.md
#>
param(
    [ValidateRange(1, 50)][int]$Rounds = 5,
    # Target length of each 50-client run. With several client threads, redis-benchmark can
    # notice the end of a run up to 250 ms late, so short runs under-report requests/s:
    # 10 s keeps that error under 2.5%.
    [ValidateRange(1, 600)][int]$Seconds = 10,
    [string]$Output = "bench/results/phase5-overhead.md"
)

$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

$ClientImage = "redis:8"
$Clients = 50
$Threads = 2          # 1 thread can't saturate Redis, and 4 were slower than 2
$OneClientSeconds = 3 # single-threaded, so timed exactly
$Keys = 1000
$Value = "customer asked for a call back on 98765 43210 or a mail to test.user@example.com about the late order"
$Masked = "customer asked for a call back on <PHONE_IN> or a mail to <EMAIL> about the late order"

$composeImage = Select-String -Path "docker-compose.yml" -Pattern "image:\s*(\S+)" | Select-Object -First 1
$Upstreams = @(
    @{
        Name = "redis"; Title = "Upstream: redis:7 (in memory, no persistence)"; Image = "redis:7"
        RunArgs = @(); Command = @("redis-server", "--save", "", "--appendonly", "no", "--bind", "127.0.0.1")
        OneClient = $true
    }
    @{
        Name = "blobasaur"; Title = "Upstream: blobasaur (SQLite)"; Image = $composeImage.Matches[0].Groups[1].Value
        RunArgs = @("-v", "$((Get-Location).Path)/config/blobasaur.toml:/app/config.toml:ro", "-v", "/app/data")
        Command = @(); OneClient = $false
    }
)

# Each scenario reads or writes its own keys. "{t}" becomes d, p or t (direct, plain, TLS):
# each proxy has its own keystore, so they must not share encrypted keys.
$Scenarios = @(
    @{ Op = "SET"; Name = "direct"; User = $null; Key = "bench:{t}__rand_int__:note" }
    @{ Op = "SET"; Name = "allow"; User = "admin"; Key = "bench:{t}__rand_int__:note" }
    @{ Op = "SET"; Name = "redact"; User = "admin"; Key = "ticket:{t}__rand_int__:note" }
    @{ Op = "SET"; Name = "encrypt"; User = "admin"; Key = "user:{t}__rand_int__:note" }
    @{ Op = "GET"; Name = "direct"; User = $null; Key = "bench:{t}__rand_int__:note" }
    @{ Op = "GET"; Name = "allow"; User = "admin"; Key = "bench:{t}__rand_int__:note" }
    @{ Op = "GET"; Name = "redact, analyst"; User = "analyst"; Key = "ticket:{t}__rand_int__:note" }
    @{ Op = "GET"; Name = "encrypt, admin"; User = "admin"; Key = "user:{t}__rand_int__:note" }
    @{ Op = "GET"; Name = "encrypt, analyst"; User = "analyst"; Key = "user:{t}__rand_int__:note" }
)
$Cells = foreach ($s in $Scenarios) {
    $transports = if ($s.User) { @("plain", "TLS") } else { @("direct") }
    foreach ($t in $transports) {
        $letter = @{ direct = "d"; plain = "p"; TLS = "t" }[$t]
        @{
            Op = $s.Op; Name = $s.Name; User = $s.User; Transport = $t
            Key = $s.Key.Replace("{t}", $letter)
        }
    }
}

$run = [guid]::NewGuid().ToString("N").Substring(0, 8)
$work = Join-Path ([System.IO.Path]::GetTempPath()) "pqv-bench-$run"
$Passwords = @{
    admin = [guid]::NewGuid().ToString("N"); analyst = [guid]::NewGuid().ToString("N")
}
$passphrase = [guid]::NewGuid().ToString("N")

# Runs docker and returns its stdout lines. stderr is kept only for the error message:
# redis-benchmark always warns there that CONFIG GET isn't supported.
function Invoke-Docker([string[]]$DockerArgs) {
    $ErrorActionPreference = "Continue"
    $all = & docker @DockerArgs 2>&1
    $code = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($code -ne 0) { throw "docker $($DockerArgs[0]) failed ($code):`n$($all -join "`n")" }
    return $all | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] } | ForEach-Object { "$_" }
}

function Get-ConnectionArgs($Cell) {
    $port = @{ direct = "6379"; plain = "6390"; TLS = "6391" }[$Cell.Transport]
    $a = @("-h", "127.0.0.1", "-p", $port)
    if ($Cell.User) { $a += @("--user", $Cell.User, "-a", $Passwords[$Cell.User]) }
    if ($Cell.Transport -eq "TLS") { $a += @("--tls", "--cacert", "/keys/tls-cert.pem") }
    return $a
}

function Invoke-Cell([string]$Client, $Cell, [int]$Requests, [int]$Concurrency) {
    $a = @("exec", $Client, "redis-benchmark") + (Get-ConnectionArgs $Cell)
    $a += @("-c", "$Concurrency", "-n", "$Requests", "-r", "$Keys", "--csv")
    if ($Concurrency -gt 1) { $a += @("--threads", "$Threads") }
    $a += @($Cell.Op, $Cell.Key)
    if ($Cell.Op -eq "SET") { $a += $Value }
    $lines = @(Invoke-Docker $a)
    # "title","rps","avg","min","p50","p95","p99","max" (latencies in ms)
    $number = '"([\d.]+)"'
    $pattern = '^".*",' + ((1..7 | ForEach-Object { $number }) -join ",") + '$'
    foreach ($line in $lines) {
        if ($line.Trim() -match $pattern) {
            return @{ Rps = [double]$Matches[1]; P50 = [double]$Matches[4]; P99 = [double]$Matches[6] }
        }
    }
    throw "no result in redis-benchmark output:`n$($lines -join "`n")"
}

function Invoke-Cli([string]$Client, $Cell, [string[]]$Command) {
    $a = @("exec", $Client, "redis-cli") + (Get-ConnectionArgs $Cell) + @("--no-auth-warning") + $Command
    return (Invoke-Docker $a) -join "`n"
}

function Assert-That([bool]$Condition, [string]$What) {
    if (-not $Condition) { throw "check failed: $What" }
}

# One read per scenario, and the raw stored value: the cell must measure what it claims.
function Test-Cells([string]$Client, [string]$TlsProxy) {
    $raw = $Cells | Where-Object { $_.Transport -eq "direct" } | Select-Object -First 1
    foreach ($cell in $Cells | Where-Object { $_.Op -eq "GET" }) {
        $key = $cell.Key.Replace("__rand_int__", "000000000007")
        $what = "$($cell.Name) over $($cell.Transport)"
        $expected = if ($cell.User -eq "analyst" -or $cell.Name -like "redact*") { $Masked } else { $Value }
        Assert-That ((Invoke-Cli $Client $cell @("GET", $key)) -ceq $expected) "$what returns the expected value"
        $stored = Invoke-Cli $Client $raw @("GET", $key)
        if ($cell.Name -like "encrypt*") {
            Assert-That ($stored.StartsWith("PQV1")) "$what stores an envelope"
        } else {
            Assert-That ($stored -ceq $expected) "$what stores the expected value"
        }
    }
    $log = (Invoke-Docker @("logs", $TlsProxy)) -join "`n"
    Assert-That ($log -match "kx=X25519MLKEM768") "TLS connections use X25519MLKEM768"
    Assert-That ($log -notmatch "kx=(?!X25519MLKEM768)") "no TLS connection uses another group"
}

function Wait-Ready([string]$Client, $Cell) {
    for ($i = 0; $i -lt 60; $i++) {
        try { [void](Invoke-Cli $Client $Cell @("GET", "bench:ready")); return } catch { Start-Sleep -Milliseconds 500 }
    }
    throw "not ready after 30 s: $($Cell.Transport)"
}

function Get-Summary([double[]]$Values, [string]$Format) {
    $sorted = @($Values | Sort-Object)
    $mid = [math]::Floor($sorted.Count / 2)
    $median = if ($sorted.Count % 2) { $sorted[$mid] } else { ($sorted[$mid - 1] + $sorted[$mid]) / 2 }
    $inv = [cultureinfo]::InvariantCulture
    return @{
        Median = $median
        Text = [string]::Format($inv, "{0:$Format} ({1:$Format}-{2:$Format})", $median, $sorted[0], $sorted[-1])
    }
}

# Markdown rows for one table. $Last turns (cell summary, direct summary) into the last column.
function Get-Rows($Results, [scriptblock]$Last) {
    $direct = @{}
    foreach ($cell in $Cells) {
        $runs = @($Results | Where-Object { $_.op -eq $cell.Op -and $_.scenario -eq $cell.Name -and $_.transport -eq $cell.Transport })
        $s = @{
            Rps = Get-Summary ($runs | ForEach-Object { $_.rps }) "N0"
            P50 = Get-Summary ($runs | ForEach-Object { $_.p50_ms }) "F3"
            P99 = Get-Summary ($runs | ForEach-Object { $_.p99_ms }) "F3"
        }
        if ($cell.Transport -eq "direct") { $direct[$cell.Op] = $s }
        $change = if ($cell.Transport -eq "direct") { "" } else { & $Last $s $direct[$cell.Op] }
        $name = if ($cell.User) { $cell.Name } else { "none (direct)" }
        $transport = if ($cell.User) { $cell.Transport } else { "plain" }
        "| $($cell.Op) | $name | $transport | $($s.Rps.Text) | $($s.P50.Text) | $($s.P99.Text) | $change |"
    }
}

$results = New-Object System.Collections.Generic.List[object]
$started = Get-Date
try {
    Write-Host "Building the proxy image..."
    [void](Invoke-Docker @("build", "-q", "-f", "bench/Dockerfile", "-t", "pqv-bench", "."))

    New-Item -ItemType Directory -Path $work, "$work/keys", "$work/config" | Out-Null
    Copy-Item "config/policy.toml" "$work/config/policy.toml"
    foreach ($port in 6390, 6391) {
        $tls = if ($port -eq 6391) { "[tls]`ncert_file = `"/keys/tls-cert.pem`"`nkey_file = `"/keys/tls-key.pem`"`n" } else { "" }
        $toml = @"
listen = "127.0.0.1:$port"
default_user = "analyst"
policy_file = "policy.toml"

[upstream]
addr = "127.0.0.1:6379"
pool_size = 64
connect_timeout_ms = 1000
request_timeout_ms = 10000

[crypto]
master_key_file = "/keys/master.key"
keystore_file = "/data/keystore.redb"

$tls
[[users]]
name = "admin"
role = "admin"
password_env = "PQV_ADMIN_PASSWORD"

[[users]]
name = "analyst"
role = "analyst"
password_env = "PQV_ANALYST_PASSWORD"
"@
        [System.IO.File]::WriteAllText("$work/config/$port.toml", $toml)
    }
    $proxyArgs = @(
        "-v", "$work/keys:/keys", "-v", "$work/config:/config:ro", "-e", "NO_COLOR=1",
        "-e", "PQV_ADMIN_PASSWORD=$($Passwords.admin)", "-e", "PQV_ANALYST_PASSWORD=$($Passwords.analyst)",
        "-e", "PQV_MASTER_PASSPHRASE=$passphrase"
    )
    [void](Invoke-Docker (@("run", "--rm") + $proxyArgs + @("pqv-bench", "keygen", "--out", "/keys/master.key")))
    [void](Invoke-Docker (@("run", "--rm") + $proxyArgs + @("pqv-bench", "gen-cert", "--out-dir", "/keys")))

    foreach ($up in $Upstreams) {
        $name = "pqv-bench-$run-$($up.Name)"
        $net = "container:$name"
        $label = @("--label", "pqv-bench=$run")
        [void](Invoke-Docker (@("run", "-d", "--name", $name) + $label + $up.RunArgs + @($up.Image) + $up.Command))
        foreach ($port in 6390, 6391) {
            [void](Invoke-Docker (@("run", "-d", "--name", "$name-$port", "--network", $net) + $label + $proxyArgs +
                    @("pqv-bench", "--config", "/config/$port.toml")))
        }
        $client = "$name-client"
        [void](Invoke-Docker (@("run", "-d", "--init", "--name", $client, "--network", $net) + $label +
                @("-v", "$work/keys/tls-cert.pem:/keys/tls-cert.pem:ro", "--entrypoint", "sleep", $ClientImage, "infinity")))
        foreach ($t in "direct", "plain", "TLS") {
            Wait-Ready $client ($Cells | Where-Object { $_.Transport -eq $t } | Select-Object -First 1)
        }

        # $Cells lists every SET before the GETs. These runs write every key, and their speed
        # decides how many requests fill the target run length.
        Write-Host "$($up.Name): writing every key and calibrating..."
        $loads = @{}
        for ($i = 0; $i -lt $Cells.Count; $i++) {
            $rate = (Invoke-Cell $client $Cells[$i] ($Keys * 20) $Clients).Rps
            $rate = (Invoke-Cell $client $Cells[$i] ([int][math]::Max($Keys * 20, $rate)) $Clients).Rps
            $loads[$i] = @(@{ Clients = $Clients; Requests = [int]($rate * $Seconds) })
            if ($up.OneClient) {
                $rate = (Invoke-Cell $client $Cells[$i] 2000 1).Rps
                $loads[$i] += @{ Clients = 1; Requests = [int]($rate * [math]::Min($Seconds, $OneClientSeconds)) }
            }
        }
        Test-Cells $client "$name-6391"

        for ($round = 1; $round -le $Rounds; $round++) {
            Write-Host "$($up.Name): round $round of $Rounds"
            for ($i = 0; $i -lt $Cells.Count; $i++) {
                $cell = $Cells[$i]
                foreach ($load in $loads[$i]) {
                    $r = Invoke-Cell $client $cell $load.Requests $load.Clients
                    $results.Add([pscustomobject]@{
                            upstream = $up.Name; clients = $load.Clients; op = $cell.Op; scenario = $cell.Name
                            transport = $cell.Transport; round = $round; requests = $load.Requests
                            rps = $r.Rps; p50_ms = $r.P50; p99_ms = $r.P99
                        })
                }
            }
        }
        Test-Cells $client "$name-6391"
        Invoke-Docker (@("rm", "-fv") + @(Invoke-Docker @("ps", "-aq", "--filter", "label=pqv-bench=$run"))) | Out-Null
    }

    $vm = (Invoke-Docker @("info", "--format", "{{.OperatingSystem}} {{.ServerVersion}}|{{.KernelVersion}}|{{.NCPU}}|{{.MemTotal}}")) -split "\|"
    $vmGb = [string]::Format([cultureinfo]::InvariantCulture, "{0:F1}", [double]$vm[3] / 1GB)
    $machine = if ($env:OS -eq "Windows_NT") {
        $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
        $ram = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1)
        $scheme = ("$(powercfg /getactivescheme)" -replace '^.*\((.*)\).*$', '$1')
        "$($cpu.Name.Trim()), $($cpu.NumberOfCores) cores / $($cpu.NumberOfLogicalProcessors) threads, $ram GB RAM, $((Get-CimInstance Win32_OperatingSystem).Caption), power plan '$scheme'"
    } else { "$(uname -srm)" }
    $versions = @(
        Invoke-Docker @("run", "--rm", "redis:7", "redis-server", "--version")
        Invoke-Docker @("run", "--rm", $ClientImage, "redis-benchmark", "--version")
    ) | ForEach-Object { ($_ -replace " sha=.*$", "") }
    $commit = (git rev-parse --short HEAD).Trim()
    $minutes = [math]::Round(((Get-Date) - $started).TotalMinutes)

    $percent = {
        param($s, $d)
        [string]::Format([cultureinfo]::InvariantCulture, "{0:+0;-0;0}%", ($s.Rps.Median / $d.Rps.Median - 1) * 100)
    }
    $added = {
        param($s, $d)
        [string]::Format([cultureinfo]::InvariantCulture, "{0:+0;-0;0} $([char]0xB5)s", ($s.P50.Median - $d.P50.Median) * 1000)
    }
    $tables = foreach ($up in $Upstreams) {
        $mine = $results | Where-Object { $_.upstream -eq $up.Name }
        "## $($up.Title)`n"
        "### $Clients clients`n"
        "| Command | Policy action | Transport | Requests/s | p50 (ms) | p99 (ms) | Requests/s vs direct |"
        "|---|---|---|---:|---:|---:|---:|"
        Get-Rows ($mine | Where-Object { $_.clients -gt 1 }) $percent
        ""
        if ($up.OneClient) {
            "### 1 client: the time added per request`n"
            "With one request in flight nothing queues, so the last column is the proxy's own cost"
            "plus one extra loopback hop.`n"
            "| Command | Policy action | Transport | Requests/s | p50 (ms) | p99 (ms) | Added to p50 |"
            "|---|---|---|---:|---:|---:|---:|"
            Get-Rows ($mine | Where-Object { $_.clients -eq 1 }) $added
            ""
        }
    }

    $report = @"
# Phase 5: proxy overhead

**Measured inside Docker Desktop's Linux VM**, not natively on Windows. The client, the proxy
and the upstream share one container network namespace and talk over Linux loopback.

Every number is the **median (min-max) of $Rounds rounds**.

- Date: $($started.ToString("yyyy-MM-dd")), commit $commit, $minutes minutes in total
- Command: ``.\bench\overhead.ps1``; every single run is in ``phase5-overhead.csv``
- Machine: $machine
- Linux VM: $($vm[0]), kernel $($vm[1]), **limited to $($vm[2]) CPUs and $vmGb GB of memory**; no per-container limits
- Proxy: release build on rust:1.90-bookworm, ``pool_size = 64``, shipped ``config/policy.toml``
- Upstreams: $($versions[0]); $($Upstreams[1].Image -replace "@.*$", "")
- Client: $($versions[1]), $Clients connections, $Threads threads, no pipelining
- Value: $($Value.Length) bytes with one synthetic phone number and one email; $Keys random keys, all written
  before the first measurement, so no run includes creating a subject key
- Run length: about $Seconds s with $Clients clients, $([math]::Min($Seconds, $OneClientSeconds)) s with 1 client. With several client threads, redis-benchmark can
  notice the end of a run up to 250 ms late, so requests/s can read up to $([math]::Round(25 / $Seconds, 1))% low: ignore
  smaller differences in the $Clients-client tables.
- TLS: TLS 1.3, every connection negotiated X25519MLKEM768 (checked in the proxy's log). Connections stay
  open for a whole run, so handshake cost is not visible here; see ``phase4-tls.md``.

$($tables -join "`n")
"@
    New-Item -ItemType Directory -Force (Split-Path -Parent $Output) | Out-Null
    $root = (Get-Location).Path
    $path = if ([System.IO.Path]::IsPathRooted($Output)) { $Output } else { Join-Path $root $Output }
    $csv = [System.IO.Path]::ChangeExtension($path, ".csv")
    [System.IO.File]::WriteAllText($path, ($report.Trim() -replace "`r`n", "`n") + "`n")
    [System.IO.File]::WriteAllText($csv, (($results | ConvertTo-Csv -NoTypeInformation) -join "`n") + "`n")
    Write-Host "`n$report`nWritten to $path and $csv"
} finally {
    $left = @(docker ps -aq --filter "label=pqv-bench=$run")
    if ($left.Count) { docker rm -fv $left | Out-Null }
    if (Test-Path $work) { Remove-Item -Recurse -Force $work }
}
