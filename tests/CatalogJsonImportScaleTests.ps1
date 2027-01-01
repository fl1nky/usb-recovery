param([switch]$Quick)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$rows=if($Quick){128}else{10000}
# A new, non-linked directory for this invocation; cleanup is exact files only.
$out=Join-Path $root ('.build\wave12-json-scale\'+[Guid]::NewGuid().ToString('N'))
$dir=New-Object System.IO.DirectoryInfo($out)
for($p=$dir;$null -ne $p;$p=$p.Parent){
    if($p.Exists -and ($p.Attributes -band [IO.FileAttributes]::ReparsePoint)){
        throw 'Linked benchmark path is not supported.'
    }
}
if($dir.Exists){throw 'Benchmark directory collision.'}
$dir.Create()
$exe=Join-Path $out 'CatalogJsonImportScaleTests.exe'
$fixture=Join-Path $out 'files-index.json'
try {
    $csc=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    $wpf=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\WPF'
    $sources=@(Get-ChildItem -LiteralPath (Join-Path $root 'src\Recovery') -Recurse -File -Filter '*.cs' | Sort-Object FullName | Select-Object -ExpandProperty FullName)
    $opts=@('/nologo','/target:exe','/platform:x64','/optimize+','/warnaserror+','/codepage:65001','/main:CatalogJsonImportScaleTests',
        '/reference:System.IO.Compression.dll','/reference:System.IO.Compression.FileSystem.dll','/reference:System.Windows.Forms.dll',
        '/reference:System.Drawing.dll','/reference:System.Web.Extensions.dll','/reference:System.Runtime.WindowsRuntime.dll','/reference:System.Xaml.dll',
        ('/reference:'+(Join-Path $wpf 'PresentationCore.dll')),('/reference:'+(Join-Path $wpf 'PresentationFramework.dll')),
        ('/reference:'+(Join-Path $wpf 'WindowsBase.dll')),('/reference:'+(Join-Path $wpf 'WindowsFormsIntegration.dll')))
    & $csc @opts ('/out:'+$exe) @sources (Join-Path $PSScriptRoot 'CatalogJsonImportScaleTests.cs')
    if($LASTEXITCODE-ne 0){throw 'Scale harness build failed.'}
    Copy-Item -LiteralPath (Join-Path $root 'src\Recovery\app.config') -Destination ($exe+'.config')
    function Run-Worker([string]$mode) {
        $raw=& $exe $mode $out $rows
        if($LASTEXITCODE-ne 0){throw ('Scale worker failed: '+$mode)}
        return ($raw | ConvertFrom-Json)
    }
    $expected=Run-Worker 'generate'
    $rawSha=(Get-FileHash -LiteralPath $fixture -Algorithm SHA256).Hash
    $baseline=Run-Worker 'legacy'
    $actual=Run-Worker 'stream'
    foreach($r in @($baseline,$actual)){
        if($r.rows-ne $rows -or $r.candidates-ne $expected.candidates -or $r.jsonBytes-ne $expected.jsonBytes -or
           $r.encodedBytes-ne $expected.encodedBytes -or $r.payloadSha256-cne $expected.payloadSha256){
            throw ('Ordered typed-row parity failed: '+$r.mode)
        }
    }
    if($actual.spansSha256-cne $expected.spansSha256){throw 'Physical UTF-8 row intervals differ from writer positions.'}
    if((Get-FileHash -LiteralPath $fixture -Algorithm SHA256).Hash-cne $rawSha){throw 'Input fixture was modified.'}
    Write-Output ('PASS synthetic rows={0}, candidates={1}, input={2} B, typed payload={3} B' -f $rows,$expected.candidates,$expected.jsonBytes,$expected.encodedBytes)
    Write-Output ('Input SHA256={0}; ordered typed rows={1}; ordered [start,end) spans={2}' -f $rawSha,$actual.payloadSha256,$actual.spansSha256)
    foreach($r in @($baseline,$actual)){
        Write-Output ('{0}: elapsed incl. checkpoint={1:N0} ms, first row={2:N1} ms, thread allocated={3} B, midpoint retained managed delta={4} B, process lifetime peak working set={5} B' -f $r.mode,$r.elapsedMsIncludingCheckpoint,$r.firstProvisionalMs,$r.threadAllocatedBytes,$r.midpointManagedDeltaBytes,$r.processPeakWorkingSetBytes)
    }
    Write-Output 'Separate cold worker per mode. Timing includes digesting and midpoint forced GC. Legacy Load includes filesystem path checks. No UI, resume, or product-wide speed/memory claim.'
} finally {
    # Never recursively delete a directory or expand a pattern.
    $dir.Refresh()
    if($dir.Exists -and -not ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)){
        foreach($file in @($fixture,$exe,($exe+'.config'))){
            if([IO.File]::Exists($file)){[IO.File]::Delete($file)}
        }
        [IO.Directory]::Delete($out,$false)
    }
}
