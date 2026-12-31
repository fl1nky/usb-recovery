param([switch]$RegressionOnly,[switch]$QuickBenchmark)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$mode = if ($RegressionOnly) { 'regression' } elseif ($QuickBenchmark) { 'quick' } else { 'scale' }
$out = Join-Path $root ('.build\wave7-catalog-filtering\' + $mode)
& (Join-Path $root 'scripts\build-app.ps1') -OutputDirectory $out
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$exe = Join-Path $out 'ResultOrderSnapshotTests.exe'
$opts = @('/nologo','/target:exe','/platform:x64','/optimize+','/warnaserror+','/codepage:65001','/reference:System.Windows.Forms.dll','/reference:System.Drawing.dll','/reference:System.Web.Extensions.dll',('/reference:'+(Join-Path $out 'USB-Recovery.exe')))
& $csc @opts ('/out:'+$exe) (Join-Path $root 'src\Recovery\Recovery\Results\Queries\ResultOrderSnapshot.cs') (Join-Path $root 'src\Recovery\Recovery\Results\Queries\CatalogQuery.cs') (Join-Path $PSScriptRoot 'ResultOrderSnapshotTests.cs') (Join-Path $PSScriptRoot 'FrameworkTarget.cs')
if ($LASTEXITCODE -ne 0) { throw 'Result order regression build failed.' }
Copy-Item -LiteralPath (Join-Path $out 'USB-Recovery.exe.config') -Destination ($exe + '.config')
$testArgs = @()
if ($RegressionOnly) { $testArgs += '--regression-only' }
if ($QuickBenchmark) { $testArgs += '--quick-benchmark' }
& $exe @testArgs
if ($LASTEXITCODE -ne 0) { throw 'Result order regression failed.' }
