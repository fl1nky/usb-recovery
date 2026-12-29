# Windows x64, dependency-free Rust signature ABI. Builds only under .build.
# Requires the official x86_64-pc-windows-gnu Rust target and MinGW-w64 gcc.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = (Get-Item (Join-Path $PSScriptRoot '..')).FullName
Push-Location $root
try {
    $cargoDir = Join-Path $env:USERPROFILE '.cargo/bin'
    if (Test-Path -LiteralPath $cargoDir) { $env:PATH = "$cargoDir;$env:PATH" }
    $gcc = (Get-Command gcc -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = $gcc
    $target = 'x86_64-pc-windows-gnu'
    $env:CARGO_TARGET_DIR = Join-Path $root '.build/perf-rust'
    $manifest = 'src/Recovery.Native/rust-signature-scan/Cargo.toml'
    $common = @('--manifest-path',$manifest,'--target',$target,'--offline','--locked','--release')
    function Checked([string]$program, [string[]]$arguments) {
        & $program @arguments
        if ($LASTEXITCODE -ne 0) { throw "$program exited with $LASTEXITCODE" }
    }
    $dll = Join-Path $env:CARGO_TARGET_DIR "$target/release/usb_recovery_scan.dll"
    $abi = Join-Path $env:CARGO_TARGET_DIR 'abi'
    [void][IO.Directory]::CreateDirectory($abi)
    Checked 'cargo' (@('test') + $common)
    Checked 'cargo' (@('build') + $common)
    Checked 'python' @('tests/native-performance/test_signature_scan.py',$dll)
    Copy-Item -LiteralPath $dll -Destination (Join-Path $abi 'usb-recovery-scan.dll') -Force
    Checked 'cargo' (@('test') + $common + @('--features','force-scalar'))
    Checked 'cargo' (@('build') + $common + @('--features','force-scalar'))
    Checked 'python' @('tests/native-performance/test_signature_scan.py',$dll)
    Checked 'python' @('tests/native_signature_benchmark.py','--skip-baseline','--native-implementation','rust','--native-dll',(Join-Path $abi 'usb-recovery-scan.dll'),'--mib','4','--repeats','1')
    Write-Output ("PASS Rust ABI parity. SIMD-dispatched DLL: {0}" -f (Join-Path $abi 'usb-recovery-scan.dll'))
} finally { Pop-Location }
