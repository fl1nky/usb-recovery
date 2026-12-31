param()
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root '.build\wave8-early-preview'
& (Join-Path $root 'scripts\build-app.ps1') -OutputDirectory $out
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$exe = Join-Path $out 'EarlyRecoveryPreviewTests.exe'
$opts = @('/nologo','/target:exe','/platform:x64','/optimize+','/warnaserror+','/codepage:65001','/reference:System.Windows.Forms.dll','/reference:System.Drawing.dll','/reference:System.Web.Extensions.dll',('/reference:'+(Join-Path $out 'USB-Recovery.exe')))
& $csc @opts ('/out:'+$exe) (Join-Path $PSScriptRoot 'EarlyRecoveryPreviewTests.cs') (Join-Path $PSScriptRoot 'FrameworkTarget.cs')
if ($LASTEXITCODE -ne 0) { throw 'Early preview regression build failed.' }
Copy-Item -LiteralPath (Join-Path $out 'USB-Recovery.exe.config') -Destination ($exe + '.config')
& $exe
if ($LASTEXITCODE -ne 0) { throw 'Early preview regression failed.' }
