<#
.SYNOPSIS
    Phase 1 baseline: redis-benchmark direct to blobasaur vs through the PQ-Vault proxy.

.DESCRIPTION
    Prerequisites:
      1. blobasaur running:             docker compose up -d
      2. the proxy running (release):   cargo run --release -- --config config/pqv.toml
      3. $env:PQV_ANALYST_PASSWORD set (or present in .env)

    redis-benchmark runs in Docker and reaches the host through host.docker.internal.
    The results are written to bench/results/phase1-baseline.md.

.EXAMPLE
    .\bench\baseline.ps1
    .\bench\baseline.ps1 -Requests 200000 -Clients 50
#>
param(
    [int]$Requests = 100000,
    [int]$Clients = 50,
    [string]$Config = "config/pqv.toml",
    [string]$Output = "bench/results/phase1-baseline.md"
)

$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

function Get-DotEnvValue([string]$Name) {
    if (-not (Test-Path ".env")) { return $null }
    $line = Get-Content ".env" | Where-Object { $_ -match "^\s*$Name\s*=" } | Select-Object -First 1
    if ($line) { return ($line -split "=", 2)[1].Trim() }
    return $null
}

function Test-Port([int]$Port) {
    try {
        $tcp = [System.Net.Sockets.TcpClient]::new("127.0.0.1", $Port)
        $tcp.Dispose()
        return $true
    } catch { return $false }
}

# Runs redis-benchmark and returns only its summary lines, e.g.
#   "SET: 2590.00 requests per second, p50=18.671 msec"
# (without a TTY it also prints one progress line per second, which we drop).
function Invoke-Benchmark([int]$Port, [string[]]$AuthArgs) {
    $dockerArgs = @("run", "--rm", "redis:7", "redis-benchmark",
        "-h", "host.docker.internal", "-p", "$Port") + $AuthArgs +
        @("-t", "set,get", "-n", "$Requests", "-c", "$Clients", "-q")
    # redis-benchmark writes a CONFIG warning to stderr; in Windows PowerShell 5.1 that
    # becomes a terminating error under "Stop", so relax it for this call only.
    $ErrorActionPreference = "Continue"
    $raw = & docker @dockerArgs 2>&1 | ForEach-Object { "$_" }
    $ErrorActionPreference = "Stop"
    if ($LASTEXITCODE -ne 0) { throw "redis-benchmark failed on port ${Port}:`n$($raw -join "`n")" }
    return $raw | ForEach-Object { ($_ -split "`r")[-1].Trim() } |
        Where-Object { $_ -match "requests per second" }
}

# "SET: 2590.00 requests per second, p50=18.671 msec" -> @{ SET = @{ Rps = 2590.0; P50 = 18.671 } }
function ConvertTo-Results([string[]]$Lines) {
    $results = @{}
    foreach ($line in $Lines) {
        if ($line -match "^(\w+): ([\d.]+) requests per second, p50=([\d.]+) msec") {
            $results[$Matches[1]] = @{ Rps = [double]$Matches[2]; P50 = [double]$Matches[3] }
        }
    }
    return $results
}

function Format-Table-Row([string]$Test, $Direct, $Proxied) {
    $change = ($Proxied.Rps - $Direct.Rps) / $Direct.Rps * 100
    "| $Test | {0:N0} | {1:N0} | {2:+0.0;-0.0}% | {3:N2} | {4:N2} |" -f `
        $Direct.Rps, $Proxied.Rps, $change, $Direct.P50, $Proxied.P50
}

$password = $env:PQV_ANALYST_PASSWORD
if (-not $password) { $password = Get-DotEnvValue "PQV_ANALYST_PASSWORD" }
if (-not $password) { throw "Set PQV_ANALYST_PASSWORD (or put it in .env) first." }

if (-not (Test-Port 6379)) { throw "blobasaur is not listening on 6379. Run: docker compose up -d" }
if (-not (Test-Port 6390)) { throw "The proxy is not listening on 6390. Run: cargo run --release -- --config $Config" }

$poolLine = Get-Content $Config | Where-Object { $_ -match "^\s*pool_size\s*=\s*(\d+)" } | Select-Object -First 1
$poolSize = if ($poolLine -match "(\d+)") { $Matches[1] } else { "64 (default)" }

Write-Host "Direct to blobasaur (:6379)..."
$direct = Invoke-Benchmark 6379 @()
Write-Host "Through PQ-Vault (:6390)..."
$proxied = Invoke-Benchmark 6390 @("-a", $password)

$d = ConvertTo-Results $direct
$p = ConvertTo-Results $proxied
$rows = foreach ($test in @("SET", "GET")) {
    if (-not $d[$test] -or -not $p[$test]) { throw "Missing $test result in redis-benchmark output." }
    Format-Table-Row $test $d[$test] $p[$test]
}

$cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1)
$ramGb = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1)
$os = (Get-CimInstance Win32_OperatingSystem).Caption
$commit = (git rev-parse --short HEAD).Trim()

$report = @"
# Phase 1 baseline: direct vs proxied

- Date: $(Get-Date -Format "yyyy-MM-dd HH:mm")
- Commit: $commit
- Machine: $($cpu.Name.Trim()), $($cpu.NumberOfCores) cores / $($cpu.NumberOfLogicalProcessors) threads, $ramGb GB RAM, $os
- redis-benchmark: ``-t set,get -n $Requests -c $Clients -q`` (redis:7 image, in Docker)
- Proxy: release build, upstream ``pool_size = $poolSize``, plain TCP (no TLS yet)

## Summary

| Test | Direct rps | Proxied rps | Change | Direct p50 (ms) | Proxied p50 (ms) |
|---|---:|---:|---:|---:|---:|
$($rows -join "`n")

## Direct to blobasaur (:6379)

``````
$($direct -join "`n")
``````

## Through PQ-Vault (:6390)

``````
$($proxied -join "`n")
``````

## Notes

- Both paths cross Docker Desktop's network boundary. The direct path crosses it once
  (benchmark container -> blobasaur container). The proxied path crosses it twice
  (benchmark container -> proxy on the host -> blobasaur container), so part of the
  overhead is Docker networking, not the proxy itself.
- redis-benchmark sends ``CONFIG GET`` at startup. Neither blobasaur nor the proxy (not on
  the allowlist) supports it; redis-benchmark prints a warning and carries on.
- Each proxy session handles one command at a time and each command borrows one upstream
  connection, so throughput is bounded by ``min(clients, pool_size)`` round trips in flight.
- SET throughput is dominated by blobasaur's write path (SQLite), which takes many
  milliseconds per write even when accessed directly, so the proxy's own overhead shows up
  mainly in the GET numbers.
- Single runs on a laptop vary by several percent between runs; compare trends, not digits.
"@

New-Item -ItemType Directory -Force (Split-Path -Parent $Output) | Out-Null
$report | Out-File -FilePath $Output -Encoding utf8
Write-Host "`n$report"
Write-Host "Written to $Output"
