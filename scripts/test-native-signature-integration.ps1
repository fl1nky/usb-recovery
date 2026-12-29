# Windows x64, .NET Framework 4.8 csc + optional installed .NET 8 runtime.
# GCC is only required for the native tests. Run -ManagedOnly to verify the
# normal product fallback without tooling or a DLL. No downloads or drives.
param([switch]$ManagedOnly, [switch]$FrameworkOnly)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path (Join-Path $root '.build\perf-integration') ([guid]::NewGuid().ToString('N'))
$native = Join-Path $work 'native'
$missing = Join-Path $work 'missing'
$wrong = Join-Path $work 'wrong-abi'
$partial = Join-Path $work 'partial'
$null = New-Item -ItemType Directory -Force -Path $native,$missing,$wrong,$partial
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$dotnet = Get-Command dotnet -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$on8 = !$FrameworkOnly -and $dotnet -and ((& $dotnet.Source --list-runtimes) -match '^Microsoft\.NETCore\.App 8\.')
function Invoke-Checked([string]$Program, [string[]]$Argv) {
    & $Program @Argv
    if ($LASTEXITCODE -ne 0) { throw "$Program exited with $LASTEXITCODE" }
}
$sources = @('src\Recovery\Infrastructure\FastVectorScanner.cs', 'src\Recovery\Infrastructure\NativeSignatureScanV1.cs',
    'tests\NativeSignatureIntegrationTests.cs') | ForEach-Object { Join-Path $root $_ }
$exe = Join-Path $native 'scanner-integration.exe'
Invoke-Checked $csc (@('/nologo','/target:exe','/platform:x64','/optimize+','/warnaserror+',"/out:$exe") + $sources)
$runtimeConfig = Join-Path $work 'scanner.runtimeconfig.json'
if ($on8) {
    [IO.File]::WriteAllText($runtimeConfig, '{"runtimeOptions":{"tfm":"net8.0","framework":{"name":"Microsoft.NETCore.App","version":"8.0.0"}}}')
}
foreach ($d in @($missing, $wrong, $partial)) { Copy-Item -LiteralPath $exe -Destination $d }
$dll = 'usb-recovery-scan.dll'
if (!$ManagedOnly) {
    $gcc = (Get-Command gcc -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $flags = @('-std=c11','-O3','-Wall','-Wextra','-Werror','-pedantic','-DUR_SCAN_BUILD_DLL','-shared')
    Invoke-Checked $gcc ($flags + @((Join-Path $root 'src\Recovery.Native\performance\signature_scan.c'),'-o',(Join-Path $native $dll)))
    $stub = Join-Path $root 'tests\NativeSignatureAbiStub.c'
    Invoke-Checked $gcc ($flags + @('-DTEST_ABI=2',$stub,'-o',(Join-Path $wrong $dll)))
    Invoke-Checked $gcc ($flags + @('-DTEST_ABI=1',$stub,'-o',(Join-Path $partial $dll)))
}
function Test-Mode([string]$Directory, [string]$Mode, [string]$SwitchValue) {
    [Environment]::SetEnvironmentVariable('USB_RECOVERY_NATIVE_SCAN', $SwitchValue, 'Process')
    $program = Join-Path $Directory 'scanner-integration.exe'
    Invoke-Checked $program @($Mode)
    if ($on8) {
        Invoke-Checked $dotnet.Source @('exec','--runtimeconfig',$runtimeConfig,$program,$Mode)
    }
}
$previous = [Environment]::GetEnvironmentVariable('USB_RECOVERY_NATIVE_SCAN', 'Process')
try {
    # While the absent-DLL test executes, the current directory has the real DLL.
    # A name-only P/Invoke (unsafe search path) must not pass this test.
    Push-Location $native
    try {
        Test-Mode $native 'managed' '0'
        Test-Mode $missing 'missing' '1'
        if (!$ManagedOnly) {
            Test-Mode $native 'native' '1'
            Test-Mode $wrong 'incompatible' '1'
            Test-Mode $partial 'rollback' '1'
        }
    } finally { Pop-Location }
} finally {
    [Environment]::SetEnvironmentVariable('USB_RECOVERY_NATIVE_SCAN', $previous, 'Process')
}
if (!$on8) { Write-Output 'Note: .NET 8 runtime unavailable or -FrameworkOnly selected.' }
Write-Output ("PASS integration. Isolated artifacts: {0}" -f $work)
