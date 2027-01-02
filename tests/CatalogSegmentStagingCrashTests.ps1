# Windows-only. Never pass a source, drive or worker PID to this test.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$base = [IO.Path]::GetFullPath((Join-Path $root '.build\wave14-staging-crash'))
$out = [IO.Path]::GetFullPath((Join-Path $base ([Guid]::NewGuid().ToString('N'))))
$dir = [IO.DirectoryInfo]::new($out)
for ($p=$dir; $null -ne $p; $p=$p.Parent) {
    if ($p.Exists -and ($p.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Refusing linked test directory.'
    }
}
if ($dir.Exists -or [IO.File]::Exists($out) -or $dir.Parent.FullName -ne $base) {
    throw 'Test requires a fresh, directly owned run directory.'
}
$dir.Create()
function Remove-OwnedEntry([IO.FileSystemInfo] $entry) {
    $full = [IO.Path]::GetFullPath($entry.FullName)
    if ($full -ne $out -and !$full.StartsWith($out+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) {
        throw 'Refusing to clean outside this run.'
    }
    $entry.Refresh()
    if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Refusing to traverse linked test output.' }
    if ($entry -is [IO.DirectoryInfo]) {
        foreach ($child in $entry.GetFileSystemInfos()) { Remove-OwnedEntry $child }
        $entry.Delete($false) # only when empty
    } else { $entry.Delete() }
}
$exe = Join-Path $out 'CatalogSegmentStagingCrashTests.exe'
try {
    $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    $wpf = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\WPF'
    $sources = @(Get-ChildItem -LiteralPath (Join-Path $root 'src\Recovery') -Recurse -File -Filter '*.cs' | Sort-Object FullName | Select-Object -ExpandProperty FullName)
    $opts = @('/nologo','/target:exe','/platform:x64','/optimize+','/warnaserror+','/codepage:65001',
        '/main:CatalogSegmentStagingCrashTests','/reference:System.IO.Compression.dll','/reference:System.IO.Compression.FileSystem.dll',
        '/reference:System.Windows.Forms.dll','/reference:System.Drawing.dll','/reference:System.Web.Extensions.dll',
        '/reference:System.Runtime.WindowsRuntime.dll','/reference:System.Xaml.dll',
        ('/reference:'+(Join-Path $wpf 'PresentationCore.dll')),('/reference:'+(Join-Path $wpf 'PresentationFramework.dll')),
        ('/reference:'+(Join-Path $wpf 'WindowsBase.dll')),('/reference:'+(Join-Path $wpf 'WindowsFormsIntegration.dll')))
    & $csc @opts ('/out:'+$exe) @sources (Join-Path $PSScriptRoot 'CatalogSegmentStagingCrashTests.cs')
    if ($LASTEXITCODE -ne 0) { throw 'Crash harness did not compile.' }
    Copy-Item -LiteralPath (Join-Path $root 'src\Recovery\app.config') -Destination ($exe+'.config')
    & $exe
    if ($LASTEXITCODE -ne 0) { throw 'Crash harness failed.' }
} finally {
    # Never resolve a new target for cleanup after a directory substitution.
    for ($p=$dir; $null -ne $p; $p=$p.Parent) {
        $p.Refresh()
        if ($p.Exists -and ($p.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Cleanup stopped at linked ancestor.' }
    }
    if ($dir.Exists) { Remove-OwnedEntry $dir }
}
