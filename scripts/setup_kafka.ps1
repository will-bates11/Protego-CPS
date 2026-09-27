<#
.SYNOPSIS
Downloads, verifies and prepares Apache Kafka for local development.

.DESCRIPTION
Downloads the Kafka release archive and its published SHA-512 checksum,
refuses to continue if they do not match, extracts the archive with tar,
points the log directory inside the installation, and formats storage for a
single-node KRaft broker (Kafka 4 has no ZooKeeper). Requires Java 17 or
newer on PATH and tar (included with Windows 10 1803 and later).

Afterwards start the broker and create the topics with scripts\start_kafka.bat.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File scripts\setup_kafka.ps1
#>
[CmdletBinding()]
param(
    [string]$Version = "4.3.1",
    [string]$ScalaVersion = "2.13",
    [string]$Destination = (Join-Path (Join-Path $PSScriptRoot "..") "kafka"),
    # archive.apache.org keeps every release; downloads.apache.org drops old ones.
    [string]$Mirror = "https://archive.apache.org/dist/kafka"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

if ($PSVersionTable.PSVersion.Major -lt 6) {
    # Windows PowerShell 5.1 may default to TLS 1.0.
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

$onWindows = $env:OS -eq "Windows_NT"
$Destination = [IO.Path]::GetFullPath($Destination)
$name = "kafka_$ScalaVersion-$Version"
$archive = "$name.tgz"

if (Test-Path (Join-Path $Destination "bin")) {
    Write-Host "Kafka is already installed in $Destination"
    exit 0
}
if (-not (Get-Command java -ErrorAction SilentlyContinue)) {
    throw "Java 17 or newer is required on PATH to run Kafka."
}
if (-not (Get-Command tar -ErrorAction SilentlyContinue)) {
    throw "tar is required (included with Windows 10 1803 and later)."
}

function Get-ExpectedSha512([string]$Text) {
    # Apache publishes "<file>: <hex in groups, over several lines>".
    $parts = $Text -split ":", 2
    if ($parts.Count -ne 2) { throw "Unrecognised checksum file format" }
    $hex = ($parts[1] -replace "\s", "").ToUpperInvariant()
    if ($hex -notmatch "^[0-9A-F]{128}$") { throw "Unrecognised checksum file format" }
    return $hex
}

$work = Join-Path ([IO.Path]::GetTempPath()) ("protego-kafka-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $archivePath = Join-Path $work $archive
    Write-Host "Downloading $Mirror/$Version/$archive"
    Invoke-WebRequest -UseBasicParsing -Uri "$Mirror/$Version/$archive" -OutFile $archivePath
    $checksumPath = "$archivePath.sha512"
    Invoke-WebRequest -UseBasicParsing -Uri "$Mirror/$Version/$archive.sha512" -OutFile $checksumPath

    $expected = Get-ExpectedSha512 (Get-Content -Raw $checksumPath)
    $actual = (Get-FileHash -Algorithm SHA512 -Path $archivePath).Hash.ToUpperInvariant()
    if ($actual -ne $expected) {
        throw "SHA-512 mismatch for $archive; the download is corrupt or has been tampered with."
    }
    Write-Host "SHA-512 checksum verified."

    tar -xzf $archivePath -C $work
    if ($LASTEXITCODE -ne 0) { throw "tar failed to extract $archive" }
    Move-Item -Path (Join-Path $work $name) -Destination $Destination
}
finally {
    Remove-Item -Recurse -Force -Path $work -ErrorAction SilentlyContinue
}

# Kafka's default log directory is under /tmp, which does not exist on Windows.
$config = Join-Path (Join-Path $Destination "config") "server.properties"
$dataDir = (Join-Path $Destination "data") -replace "\\", "/"
$lines = Get-Content $config
if (-not ($lines -match "^log\.dirs=")) { throw "log.dirs not found in $config" }
$lines -replace "^log\.dirs=.*", "log.dirs=$dataDir" | Set-Content -Encoding ASCII -Path $config

if ($onWindows) {
    $storage = Join-Path (Join-Path (Join-Path $Destination "bin") "windows") "kafka-storage.bat"
} else {
    $storage = Join-Path (Join-Path $Destination "bin") "kafka-storage.sh"
}
$clusterId = (& $storage random-uuid | Select-Object -Last 1).Trim()
if ($LASTEXITCODE -ne 0 -or -not $clusterId) { throw "kafka-storage random-uuid failed" }
& $storage format --standalone --cluster-id $clusterId --config $config
if ($LASTEXITCODE -ne 0) { throw "kafka-storage format failed" }

Write-Host "Kafka $Version is ready in $Destination"
Write-Host "Start it and create the topics with: scripts\start_kafka.bat"
