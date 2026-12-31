param([switch]$RegressionOnly,[switch]$Million)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$mode = if ($RegressionOnly) { 'regression' } elseif ($Million) { 'million' } else { 'scale' }
$out = Join-Path $root ('.build\wave10-row-store\' + $mode)
New-Item -ItemType Directory -Force -Path $out | Out-Null
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$wpf = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\WPF'
$exe = Join-Path $out 'CatalogRowStoreTests.exe'
$sources = @(Get-ChildItem -LiteralPath (Join-Path $root 'src\Recovery') -Recurse -File -Filter '*.cs' | Sort-Object FullName | Select-Object -ExpandProperty FullName)
$opts = @('/nologo','/target:exe','/platform:x64','/optimize+','/warnaserror+','/codepage:65001',
    '/main:CatalogRowStoreTests',
    '/reference:System.IO.Compression.dll','/reference:System.IO.Compression.FileSystem.dll',
    '/reference:System.Windows.Forms.dll','/reference:System.Drawing.dll','/reference:System.Web.Extensions.dll',
    '/reference:System.Runtime.WindowsRuntime.dll','/reference:System.Xaml.dll',
    ('/reference:'+(Join-Path $wpf 'PresentationCore.dll')),
    ('/reference:'+(Join-Path $wpf 'PresentationFramework.dll')),
    ('/reference:'+(Join-Path $wpf 'WindowsBase.dll')),
    ('/reference:'+(Join-Path $wpf 'WindowsFormsIntegration.dll')))
& $csc @opts ('/out:'+$exe) @sources (Join-Path $PSScriptRoot 'CatalogRowStoreTests.cs')
if ($LASTEXITCODE -ne 0) { throw 'Catalogue row-store test build failed.' }
Copy-Item -LiteralPath (Join-Path $root 'src\Recovery\app.config') -Destination ($exe + '.config')
$argsForTest = @($root)
if ($RegressionOnly) { $argsForTest += '--regression-only' }
if ($Million) { $argsForTest += '--million' }
& $exe @argsForTest
if ($LASTEXITCODE -ne 0) { throw 'Catalogue row-store test failed.' }
