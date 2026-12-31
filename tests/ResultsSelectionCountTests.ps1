param([switch]$VerifyForm)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root '.build\results-selection-count'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$options = @('/nologo','/target:exe','/platform:x64','/optimize+','/warnaserror+','/codepage:65001')
if ($VerifyForm) {
    $out = Join-Path $out 'app'
    & (Join-Path $root 'scripts\build-app.ps1') -OutputDirectory $out
    $options += @('/define:VERIFY_RESULTS_FORM','/reference:System.Windows.Forms.dll','/reference:System.Drawing.dll','/reference:System.Web.Extensions.dll',('/reference:' + (Join-Path $out 'USB-Recovery.exe')))
}
$exe = Join-Path $out 'ResultsSelectionCountTests.exe'
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
& $csc @options ("/out:" + $exe) (Join-Path $root 'src\Recovery\Recovery\Results\Queries\ResultSelectionSnapshot.cs') (Join-Path $PSScriptRoot 'ResultsSelectionCountTests.cs') (Join-Path $PSScriptRoot 'FrameworkTarget.cs')
if ($LASTEXITCODE -ne 0) { throw 'Results selection test build failed.' }
if ($VerifyForm) { Copy-Item -LiteralPath (Join-Path $out 'USB-Recovery.exe.config') -Destination ($exe + '.config') }
& $exe
if ($LASTEXITCODE -ne 0) { throw 'Results selection test failed.' }
