# SPDX-License-Identifier: MIT
# Run from PowerShell with Docker Desktop in Linux container mode.
# No Windows test executables are created. Source is mounted read-only.
[CmdletBinding()]
param(
    [switch] $Regtest,
    [switch] $Offline,
    [string] $Run
)
$ErrorActionPreference = 'Stop'
$image = 'golang:1.26.3-bookworm@sha256:386d475a660466863d9f8c766fec64d7fdad3edac2c6a05020c09534d71edb4b'
$core = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$pstb = Test-Path (Join-Path $core 'consensus/pstb/pstb.go')
$mounts = @(
    '--mount', "type=bind,source=$core,target=/src,readonly",
    '--mount', 'type=volume,source=dogego-test-mod,target=/go/pkg/mod',
    '--mount', 'type=volume,source=dogego-test-build,target=/root/.cache/go-build',
    '--workdir', '/src', '--env', 'GOTOOLCHAIN=local'
)
if (!$Offline) {
    docker run --rm @mounts $image go mod download
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
$options = @('-buildvcs=false', '-count=1')
if ($Regtest) {
    if (!$Run) { $Run = if ($pstb) { '^Test(P2MR|PSTB)' } else { '^TestP2MR' } }
    $options += @('-tags', 'regtest', '-timeout', '18m', '-run', $Run, './regtest')
} else {
    if ($Run) { $options += @('-run', $Run) }
    $options += @('-timeout', '10m', './consensus/p2mr')
    if ($pstb) { $options += @('./consensus/pstb', './wallet/pstbrecords') }
    $options += @('./consensus', './rpc', './node')
}
docker run --rm --pull=never --network none @mounts $image go test @options
exit $LASTEXITCODE
