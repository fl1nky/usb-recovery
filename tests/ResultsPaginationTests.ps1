param()
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root '.build\wave6-optimization\current'
& (Join-Path $root 'scripts\build-app.ps1') -OutputDirectory $out
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$exe = Join-Path $out 'ResultsPaginationTests.exe'
$opts = @('/nologo','/target:exe','/platform:x64','/optimize+','/warnaserror+','/codepage:65001','/reference:System.Windows.Forms.dll','/reference:System.Drawing.dll','/reference:System.Web.Extensions.dll',('/reference:'+(Join-Path $out 'USB-Recovery.exe')))
& $csc @opts ('/out:'+$exe) (Join-Path $PSScriptRoot 'ResultsPaginationTests.cs') (Join-Path $PSScriptRoot 'FrameworkTarget.cs')
if ($LASTEXITCODE -ne 0) { throw 'Results pagination regression build failed.' }
Copy-Item -LiteralPath (Join-Path $out 'USB-Recovery.exe.config') -Destination ($exe + '.config')
& $exe
if ($LASTEXITCODE -ne 0) { throw 'Results pagination regression failed.' }
