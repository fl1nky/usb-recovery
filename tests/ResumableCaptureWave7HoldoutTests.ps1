param()
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$out=Join-Path $root '.build\w7-holdout-ci'
$expectedRoot=[IO.Path]::GetFullPath((Join-Path $root '.build'))+[IO.Path]::DirectorySeparatorChar
if(-not ([IO.Path]::GetFullPath($out).StartsWith($expectedRoot,[StringComparison]::OrdinalIgnoreCase))){throw 'Holdout output escaped isolated .build'}
New-Item -ItemType Directory -Force -Path $out | Out-Null
$csc=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$opts=@('/nologo','/target:exe','/platform:x64','/optimize+','/warnaserror+','/codepage:65001','/reference:System.Web.Extensions.dll')
$test=Join-Path $PSScriptRoot 'ResumableCaptureWave7HoldoutTests.cs'
$framework=Join-Path $PSScriptRoot 'FrameworkTarget.cs'
$capture=Join-Path $out 'HoldoutCapture.exe'
$mapCheck=Join-Path $out 'HoldoutMap.exe'
Push-Location -LiteralPath $root
try {
    # Current source only: CI works with a shallow checkout and no network.
    & $csc @opts ('/out:'+$capture) (Join-Path $root 'src\Recovery\Infrastructure\ResumableCapture.cs') $test $framework
    if($LASTEXITCODE -ne 0){throw 'Wave7 capture holdout compilation failed'}
    & $capture
    if($LASTEXITCODE -ne 0){throw 'Wave7 synthetic capture holdout failed'}
    & (Join-Path $root 'scripts\build-app.ps1') -OutputDirectory $out
    $app=Join-Path $out 'USB-Recovery.exe'
    if(-not (Test-Path -LiteralPath $app)){throw 'Wave7 map holdout application build failed'}
    & $csc @opts '/define:FILE_EVIDENCE_QA' ('/reference:'+$app) ('/out:'+$mapCheck) $test $framework
    if($LASTEXITCODE -ne 0){throw 'Wave7 map holdout compilation failed'}
    Copy-Item -LiteralPath ($app+'.config') -Destination ($mapCheck+'.config')
    & $mapCheck --maps-only
    if($LASTEXITCODE -ne 0){throw 'Wave7 read-map holdout failed'}
} finally {
    Pop-Location
}
