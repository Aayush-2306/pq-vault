<#
.SYNOPSIS
    Proves that values written under an encrypt rule can't be read from blobasaur's files.

.DESCRIPTION
    1. Writes synthetic PII and unique random words through the proxy, as strings under
       user:<id>: and as hash fields under user_leakscan. Both are encrypt rules in the
       shipped config/policy.toml.
    2. Copies blobasaur's whole data directory out of its container, including the SQLite
       write-ahead logs (-wal), where the newest writes are.
    3. Searches the raw bytes of every file for each full value, each PII value, the
       digits-only form of each phone, Aadhaar and card number, and each word.
    4. Deletes the keys it wrote and the copied files.

    A scan that finds nothing only means something if it could have found something. So one
    control value is written under a key the policy allows in plaintext, and the scan is
    valid only if it finds that value and the name of every key it wrote (blobasaur stores
    key names as plain text).

    Prerequisites: blobasaur is running (docker compose up -d), the proxy is running without
    a [tls] section, and PQV_ADMIN_PASSWORD is set (or present in .env).

    Exit codes: 0 = no leak, 1 = a written value was found, 2 = the scan could not be done
    or is not valid.

.EXAMPLE
    .\tools\leak-scan.ps1
    .\tools\leak-scan.ps1 -Port 6390 -Count 200
#>
param(
    [string]$ProxyHost = "127.0.0.1",
    [int]$Port = 6390,
    [string]$User = "admin",
    [ValidateRange(2, 10000)][int]$Count = 50,
    # Container name or id. Default: the blobasaur service of this repo's docker-compose.yml.
    [string]$Container = ""
)

$ErrorActionPreference = "Stop"
# Anything unexpected means "no valid result", never "no leak".
trap { [Console]::Error.WriteLine("leak-scan: $_"); exit 2 }
Set-Location (Split-Path -Parent $PSScriptRoot)

function Get-DotEnvValue([string]$Name) {
    if (-not (Test-Path ".env")) { return $null }
    $line = Get-Content ".env" | Where-Object { $_ -match "^\s*$Name\s*=" } | Select-Object -First 1
    if ($line) { return ($line -split "=", 2)[1].Trim() }
    return $null
}

# --- A minimal RESP2 client, so the script needs no Redis tools on any platform. ---

function Send-Command([System.IO.Stream]$Stream, [string[]]$Parts) {
    $utf8 = [System.Text.Encoding]::UTF8
    $out = New-Object System.IO.MemoryStream
    $head = $utf8.GetBytes("*$($Parts.Count)`r`n")
    $out.Write($head, 0, $head.Length)
    foreach ($part in $Parts) {
        $body = $utf8.GetBytes($part)
        $head = $utf8.GetBytes("`$$($body.Length)`r`n")
        $out.Write($head, 0, $head.Length)
        $out.Write($body, 0, $body.Length)
        $out.Write([byte[]](13, 10), 0, 2)
    }
    $bytes = $out.ToArray()
    $Stream.Write($bytes, 0, $bytes.Length)
    return Read-Reply $Stream
}

function Read-Reply([System.IO.Stream]$Stream) {
    $line = New-Object System.Text.StringBuilder
    while ($true) {
        $b = $Stream.ReadByte()
        if ($b -lt 0) { throw "the proxy closed the connection" }
        # 0x15 is a TLS alert record: the listener only speaks TLS.
        if ($line.Length -eq 0 -and $b -eq 0x15) {
            throw "the proxy requires TLS; run the scan against a listener without [tls]"
        }
        if ($b -eq 10) { break }
        if ($b -ne 13) { [void]$line.Append([char]$b) }
    }
    $text = $line.ToString()
    switch ($text[0]) {
        '-' { throw "the proxy replied: $text" }
        '$' {
            $left = [int]$text.Substring(1)
            if ($left -lt 0) { return $null }
            $body = New-Object byte[] ($left + 2)
            $read = 0
            while ($read -lt $body.Length) {
                $n = $Stream.Read($body, $read, $body.Length - $read)
                if ($n -le 0) { throw "the proxy closed the connection" }
                $read += $n
            }
            return [System.Text.Encoding]::UTF8.GetString($body, 0, $left)
        }
        default { return $text.Substring(1) }
    }
}

# --- Synthetic values. ---

function Get-Digits([int]$N) {
    return -join (1..$N | ForEach-Object { Get-Random -Minimum 0 -Maximum 10 })
}

function Get-Word {
    return "word" + [guid]::NewGuid().ToString("N")
}

# One text holding every kind of PII, and everything in it that must not be found on disk.
# The checksums don't matter here, because an encrypt rule never runs the detector. The
# Aadhaar starts with 1, which no real one does, and the card uses a public test prefix.
function New-Record([int]$Index) {
    $sep = @("", " ", "-")[$Index % 3]
    $a = "1" + (Get-Digits 11)
    $aadhaar = $a.Substring(0, 4) + $sep + $a.Substring(4, 4) + $sep + $a.Substring(8)
    $c = "4111" + (Get-Digits 12)
    $card = (0, 4, 8, 12 | ForEach-Object { $c.Substring($_, 4) }) -join $sep
    $p = [string](Get-Random -Minimum 6 -Maximum 10) + (Get-Digits 9)
    $phone = @("", "+91 ", "+91-")[$Index % 3] + $p.Substring(0, 5) + $sep + $p.Substring(5)
    $letters = -join (1..5 | ForEach-Object { [char](Get-Random -Minimum 65 -Maximum 91) })
    $pan = $letters.Substring(0, 3) + "P" + $letters.Substring(3, 1) + (Get-Digits 4) + $letters.Substring(4, 1)
    $email = "person." + (Get-Digits 10) + "@example.com"
    $word = Get-Word
    $value = "$word aadhaar $aadhaar card $card phone $phone pan $pan mail $email"
    return @{
        Value = $value
        Needles = @(
            @{ What = "full value"; Text = $value }
            @{ What = "word"; Text = $word }
            @{ What = "Aadhaar as written"; Text = $aadhaar }
            @{ What = "Aadhaar digits"; Text = $a }
            @{ What = "card as written"; Text = $card }
            @{ What = "card digits"; Text = $c }
            @{ What = "phone as written"; Text = $phone }
            @{ What = "phone digits"; Text = $p }
            @{ What = "phone digits with country code"; Text = "91$p" }
            @{ What = "PAN"; Text = $pan }
            @{ What = "email"; Text = $email }
        )
    }
}

# --- The scan. ---

$password = $env:PQV_ADMIN_PASSWORD
if (-not $password) { $password = Get-DotEnvValue "PQV_ADMIN_PASSWORD" }
if (-not $password) { throw "set PQV_ADMIN_PASSWORD (or put it in .env) first" }

if (-not $Container) { $Container = docker compose ps -q blobasaur | Select-Object -First 1 }
if (-not $Container) { throw "blobasaur is not running; start it with: docker compose up -d" }

$run = [guid]::NewGuid().ToString("N").Substring(0, 12)
$copy = Join-Path ([System.IO.Path]::GetTempPath()) "pqv-leak-scan-$run"
$leaks = @()
$written = @()
$tcp = New-Object System.Net.Sockets.TcpClient
try {
    $tcp.Connect($ProxyHost, $Port)
    $tcp.NoDelay = $true
    $tcp.ReceiveTimeout = 15000
    $stream = $tcp.GetStream()
    [void](Send-Command $stream @("AUTH", $User, $password))

    $needles = @()
    for ($i = 0; $i -lt $Count; $i++) {
        $record = New-Record $i
        # Every other value is a hash field; hash namespaces allow only A-Z a-z 0-9 _.
        if ($i % 2 -eq 0) {
            $name = "user:leakscan-$run-${i}:note"
            $set = @("SET", $name); $get = @("GET", $name); $del = @("DEL", $name)
        } else {
            $name = "leakscan-$run-$i"
            $set = @("HSET", "user_leakscan", $name); $get = @("HGET", "user_leakscan", $name)
            $del = @("HDEL", "user_leakscan", $name)
        }
        [void](Send-Command $stream ($set + $record.Value))
        $written += @{ Name = $name; Del = $del }
        $back = Send-Command $stream $get
        if ($back -cne $record.Value) { throw "value $i did not read back as written" }
        $needles += $record.Needles
    }
    $control = Get-Word
    $controlKey = "leakscan-control:$run"
    [void](Send-Command $stream @("SET", $controlKey, $control))
    $written += @{ Name = $controlKey; Del = @("DEL", $controlKey) }

    New-Item -ItemType Directory -Path $copy | Out-Null
    docker cp -q "${Container}:/app/data/." $copy
    if ($LASTEXITCODE -ne 0) { throw "docker cp failed" }

    $missing = New-Object 'System.Collections.Generic.HashSet[string]'
    $written | ForEach-Object { [void]$missing.Add($_.Name) }
    [void]$missing.Add($control)
    $files = @(Get-ChildItem -Path $copy -Recurse -File)
    $totalBytes = 0
    # Latin-1 maps every byte to the character with the same number, so searching the
    # string is the same as searching the bytes (every needle is ASCII).
    $latin1 = [System.Text.Encoding]::GetEncoding(28591)
    foreach ($file in $files) {
        $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
        $totalBytes += $bytes.Length
        $text = $latin1.GetString($bytes)
        foreach ($needle in $needles) {
            if ($text.IndexOf($needle.Text, [System.StringComparison]::Ordinal) -ge 0) {
                $leaks += "$($needle.What) in $($file.Name)"
            }
        }
        foreach ($name in @($missing)) {
            if ($text.IndexOf($name, [System.StringComparison]::Ordinal) -ge 0) {
                [void]$missing.Remove($name)
            }
        }
    }
} finally {
    try {
        foreach ($item in $written) { [void](Send-Command $stream $item.Del) }
    } catch { Write-Warning "could not delete every test key: $_" }
    $tcp.Dispose()
    if (Test-Path $copy) { Remove-Item -Recurse -Force $copy }
}

Write-Host "Scanned $($files.Count) files ($([math]::Round($totalBytes / 1MB, 1)) MB) for $($needles.Count) strings from $Count values."
if ($leaks.Count -gt 0) {
    Write-Host "LEAK: $($leaks.Count) matches in blobasaur's files:"
    $leaks | Group-Object | Sort-Object Name | ForEach-Object { Write-Host "  $($_.Count) x $($_.Name)" }
    exit 1
}
if ($missing.Count -gt 0) {
    throw "not valid: the control value or $($missing.Count) written names are not in the copied files"
}
Write-Host "OK: 0 matches. The control value and all $Count key names were found, so the scan could have seen a leak."
exit 0
