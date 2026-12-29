# SPDX-License-Identifier: AGPL-3.0-or-later
# Build and test both runtime-dispatched and portable scalar C11 implementations.
# Requires 64-bit Windows, Python 3 (64-bit) and MinGW-w64 gcc/g++ on PATH.
# Only synthetic data in memory. All generated files go below .build/perf-native.
[CmdletBinding()]
param(
    [switch]$Benchmark,
    [ValidateRange(1,128)][int]$MiB = 24,
    [ValidateRange(3,30)][int]$Runs = 7
)
$ErrorActionPreference = 'Stop'
$root = (Get-Item (Join-Path $PSScriptRoot '../..')).FullName
$output = Join-Path $root '.build/perf-native'
[void][IO.Directory]::CreateDirectory($output)
function Checked([string]$tool, [string[]]$arguments) {
    & $tool @arguments
    if ($LASTEXITCODE -ne 0) { throw "$tool exited with $LASTEXITCODE" }
}
Push-Location $root
try {
    $source = 'src/Recovery.Native/performance/signature_scan.c'
    $test = 'tests/native-performance/test_signature_scan.py'
    $flags = @('-std=c11','-O3','-Wall','-Wextra','-Werror','-pedantic','-DUR_SCAN_BUILD_DLL','-shared')
    $dll = Join-Path $output 'usb-recovery-scan.dll'
    $scalarDll = Join-Path $output 'usb-recovery-scan-scalar.dll'
    $implib = Join-Path $output 'libur-scan-v1.a'
    Checked 'gcc' ($flags + @($source, "-Wl,--out-implib,$implib", '-o', $dll))
    Checked 'gcc' ($flags + @('-DUR_SCAN_FORCE_SCALAR', $source, '-o', $scalarDll))
    Checked 'python' @($test, $dll)
    Checked 'python' @($test, $scalarDll)
    if ($Benchmark) {
        $exe = Join-Path $output 'bench-signature-scan.exe'
        Checked 'g++' @('-std=c++17','-O3','-Wall','-Wextra','-Werror','-pedantic',
            'tests/native-performance/bench_signature_scan.cpp', $implib, '-o', $exe)
        $rows = Checked $exe @($MiB.ToString(), $Runs.ToString())
        $rows | ForEach-Object { Write-Output $_ }
        [IO.File]::WriteAllLines((Join-Path $output 'benchmark.csv'), [string[]]$rows,
            [Text.UTF8Encoding]::new($false))
    }
}
finally { Pop-Location }
