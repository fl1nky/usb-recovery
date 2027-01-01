param()
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root ('.build\wave13-segment-manifest\'+[Guid]::NewGuid().ToString('N'))
$dir = New-Object System.IO.DirectoryInfo($out)
for($p = $dir; $null -ne $p; $p = $p.Parent) {
    if($p.Exists -and ($p.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Linked test path is not supported.'
    }
}
if($dir.Exists) { throw 'Test directory collision.' }
$dir.Create()
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$wpf = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\WPF'
$exe = Join-Path $out 'CatalogSegmentManifestTests.exe'
$sources = @(Get-ChildItem -LiteralPath (Join-Path $root 'src\Recovery') -Recurse -File -Filter '*.cs' | Sort-Object FullName | Select-Object -ExpandProperty FullName)
$opts = @('/nologo','/target:exe','/platform:x64','/optimize+','/warnaserror+','/codepage:65001',
    '/main:CatalogSegmentManifestTests',
    '/reference:System.IO.Compression.dll','/reference:System.IO.Compression.FileSystem.dll',
    '/reference:System.Windows.Forms.dll','/reference:System.Drawing.dll','/reference:System.Web.Extensions.dll',
    '/reference:System.Runtime.WindowsRuntime.dll','/reference:System.Xaml.dll',
    ('/reference:'+(Join-Path $wpf 'PresentationCore.dll')),
    ('/reference:'+(Join-Path $wpf 'PresentationFramework.dll')),
    ('/reference:'+(Join-Path $wpf 'WindowsBase.dll')),
    ('/reference:'+(Join-Path $wpf 'WindowsFormsIntegration.dll')))
& $csc @opts ('/out:'+$exe) @sources (Join-Path $PSScriptRoot 'CatalogSegmentManifestTests.cs')
if ($LASTEXITCODE -ne 0) { throw 'Catalogue segment manifest test build failed.' }
Copy-Item -LiteralPath (Join-Path $root 'src\Recovery\app.config') -Destination ($exe + '.config')
$argsForTest = @($out)
& $exe @argsForTest
if ($LASTEXITCODE -ne 0) { throw 'Catalogue segment manifest test failed.' }
