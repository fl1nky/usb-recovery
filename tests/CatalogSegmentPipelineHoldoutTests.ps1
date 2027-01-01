param()
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root ('.build\wave13-segment-pipeline-holdout\'+[Guid]::NewGuid().ToString('N'))
$dir = [IO.DirectoryInfo]::new($out)
for ($p=$dir; $null -ne $p; $p=$p.Parent) {
    if ($p.Exists -and ($p.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Linked test directory is not supported.'
    }
}
if ($dir.Exists) { throw 'Test directory collision.' }
$dir.Create()
$exe = Join-Path $out 'CatalogSegmentPipelineHoldoutTests.exe'
try {
    $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    $wpf = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\WPF'
    $sources = @(Get-ChildItem -LiteralPath (Join-Path $root 'src\Recovery') -Recurse -File -Filter '*.cs' | Sort-Object FullName | Select-Object -ExpandProperty FullName)
    $opts = @('/nologo','/target:exe','/platform:x64','/optimize+','/warnaserror+','/codepage:65001',
        '/main:CatalogSegmentPipelineHoldoutTests',
        '/reference:System.IO.Compression.dll','/reference:System.IO.Compression.FileSystem.dll',
        '/reference:System.Windows.Forms.dll','/reference:System.Drawing.dll','/reference:System.Web.Extensions.dll',
        '/reference:System.Runtime.WindowsRuntime.dll','/reference:System.Xaml.dll',
        ('/reference:'+(Join-Path $wpf 'PresentationCore.dll')),('/reference:'+(Join-Path $wpf 'PresentationFramework.dll')),
        ('/reference:'+(Join-Path $wpf 'WindowsBase.dll')),('/reference:'+(Join-Path $wpf 'WindowsFormsIntegration.dll')))
    & $csc @opts ('/out:'+$exe) @sources (Join-Path $PSScriptRoot 'CatalogSegmentPipelineHoldoutTests.cs')
    if ($LASTEXITCODE -ne 0) { throw 'Catalogue segment pipeline holdout compile failed.' }
    Copy-Item -LiteralPath (Join-Path $root 'src\Recovery\app.config') -Destination ($exe+'.config')
    & $exe (Join-Path $out 'synthetic')
    if ($LASTEXITCODE -ne 0) { throw 'Catalogue segment pipeline holdout failed.' }
} finally {
    $dir.Refresh()
    if ($dir.Exists -and -not ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        foreach ($file in @($exe,($exe+'.config'))) {
            if ([IO.File]::Exists($file) -and -not (([IO.File]::GetAttributes($file)) -band [IO.FileAttributes]::ReparsePoint)) {
                [IO.File]::Delete($file)
            }
        }
        if ($dir.GetFileSystemInfos().Count -eq 0) { $dir.Delete($false) }
    }
}
