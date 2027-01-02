param()
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$build = Join-Path $root '.build\wave14-stage-budget'
$out = Join-Path $build ([Guid]::NewGuid().ToString('N'))
$dir = [IO.DirectoryInfo]::new($out)
for ($p=$dir; $null -ne $p; $p=$p.Parent) {
    if ($p.Exists -and ($p.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Linked test directory is not supported.'
    }
}
if ($dir.Exists) { throw 'Test directory collision.' }
$dir.Create()
$exe = Join-Path $out 'CatalogSegmentStagingBudgetTests.exe'
try {
    $framework = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
    $csc = Join-Path $framework 'csc.exe'
    $wpf = Join-Path $framework 'WPF'
    $sources = @(Get-ChildItem -LiteralPath (Join-Path $root 'src\Recovery') -Recurse -File -Filter '*.cs' |
        Sort-Object FullName | Select-Object -ExpandProperty FullName)
    $opts = @('/nologo','/target:exe','/platform:x64','/optimize+','/warnaserror+','/codepage:65001',
        '/main:CatalogSegmentStagingBudgetTests',
        '/reference:System.IO.Compression.dll','/reference:System.IO.Compression.FileSystem.dll',
        '/reference:System.Windows.Forms.dll','/reference:System.Drawing.dll','/reference:System.Web.Extensions.dll',
        '/reference:System.Runtime.WindowsRuntime.dll','/reference:System.Xaml.dll',
        ('/reference:'+(Join-Path $wpf 'PresentationCore.dll')),('/reference:'+(Join-Path $wpf 'PresentationFramework.dll')),
        ('/reference:'+(Join-Path $wpf 'WindowsBase.dll')),('/reference:'+(Join-Path $wpf 'WindowsFormsIntegration.dll')))
    & $csc @opts ('/out:'+$exe) @sources (Join-Path $PSScriptRoot 'CatalogSegmentStagingBudgetTests.cs')
    if ($LASTEXITCODE -ne 0) { throw 'Staging budget oracle compile failed.' }
    & $exe
    if ($LASTEXITCODE -ne 0) { throw 'Staging budget oracle failed.' }
} finally {
    # Delete only the one known output in this invocation's fresh directory.
    $dir.Refresh()
    if ($dir.Exists -and -not ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        if ([IO.File]::Exists($exe) -and -not (([IO.File]::GetAttributes($exe)) -band [IO.FileAttributes]::ReparsePoint)) {
            [IO.File]::Delete($exe)
        }
        if ($dir.GetFileSystemInfos().Count -eq 0) { $dir.Delete($false) }
    }
}
