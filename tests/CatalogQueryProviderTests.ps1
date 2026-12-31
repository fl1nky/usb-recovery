param([switch]$Quick)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root '.build\wave9-query-provider'
& (Join-Path $root 'scripts\build-app.ps1') -OutputDirectory $out
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$exe = Join-Path $out 'CatalogQueryProviderTests.exe'
$opts = @('/nologo','/target:exe','/platform:x64','/optimize+','/warnaserror+','/codepage:65001',('/reference:'+(Join-Path $out 'USB-Recovery.exe')))
$source=@(Get-ChildItem (Join-Path $root 'src\Recovery\Recovery\Results\Queries') -Filter '*.cs' -File | Select-Object -ExpandProperty FullName)
& $csc @opts ('/out:'+$exe) @source (Join-Path $PSScriptRoot 'CatalogQueryProviderTests.cs') (Join-Path $PSScriptRoot 'FrameworkTarget.cs')
if ($LASTEXITCODE -ne 0) { throw 'Catalog query provider test build failed.' }
Copy-Item -LiteralPath (Join-Path $out 'USB-Recovery.exe.config') -Destination ($exe + '.config')
$argsList=@(); if($Quick){$argsList+='--quick'}
& $exe @argsList
if ($LASTEXITCODE -ne 0) { throw 'Catalog query provider tests failed.' }
