# Windows x64, dependency-free experimental Rust JPEG interval validator.
# Requires the official x86_64-pc-windows-gnu target, MinGW-w64 and Python.
[CmdletBinding()]
param([switch]$Benchmark)
$ErrorActionPreference = 'Stop'
$root = (Get-Item (Join-Path $PSScriptRoot '..')).FullName
Push-Location $root
try {
    $cargoDir = Join-Path $env:USERPROFILE '.cargo/bin'
    if (Test-Path -LiteralPath $cargoDir) { $env:PATH = "$cargoDir;$env:PATH" }
    $gcc = (Get-Command gcc -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = $gcc
    $target = 'x86_64-pc-windows-gnu'
    $env:CARGO_TARGET_DIR = Join-Path $root '.build/perf-jpeg-rust'
    $manifest = 'src/Recovery.Native/rust-jpeg-entropy/Cargo.toml'
    $common = @('--manifest-path',$manifest,'--target',$target,'--offline','--locked','--release')
    function Checked([string]$program, [string[]]$arguments) {
        & $program @arguments
        if ($LASTEXITCODE -ne 0) { throw "$program exited with $LASTEXITCODE" }
    }
    Checked 'cargo' (@('test') + $common)
    Checked 'cargo' (@('build') + $common)
    $dll = Join-Path $env:CARGO_TARGET_DIR "$target/release/usb_recovery_jpeg_entropy.dll"
    $differential = @('tests/JpegEntropyRustDifferentialTests.py',$dll)
    if ($Benchmark) {
        $differential += @('--benchmark','--json',(Join-Path $env:CARGO_TARGET_DIR 'parity-benchmark.json'))
    }
    Checked 'python' $differential
    Checked 'python' @('tests/JpegEntropyNativeBridgeTests.py','--dll',$dll)
    Checked 'python' @('tests/JpegEntropyRustRecoveryTests.py','--dll',$dll)
    Write-Output ("PASS Rust JPEG interval verification: {0}" -f $dll)
} finally { Pop-Location }
