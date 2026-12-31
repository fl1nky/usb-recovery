# Pure JSON preparation / verification. No GitHub, token or network operations.
# ASCII-only script source also works in Windows PowerShell 5.1 without a BOM.
[CmdletBinding(DefaultParameterSetName='Prepare')]
param(
    [Parameter(Mandatory=$true)]
    [string]$TitleFile,
    [string]$NotesFile,
    [Parameter(Mandatory=$true, ParameterSetName='Prepare')]
    [string]$OutputFile,
    [Parameter(Mandatory=$true, ParameterSetName='Check')]
    [string]$CheckFile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Utf8 = [System.Text.UTF8Encoding]::new($false, $true)

function Read-StrictUtf8([string]$Path, [int]$MaximumBytes, [bool]$AllowBom) {
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        if ($stream.Length -gt $MaximumBytes) { throw 'Input exceeds size limit.' }
        $bytes = [byte[]]::new([int]$stream.Length)
        $offset = 0
        while ($offset -lt $bytes.Length) {
            $count = $stream.Read($bytes, $offset, $bytes.Length - $offset)
            if ($count -eq 0) { throw 'Input changed during read.' }
            $offset += $count
        }
        if ($stream.ReadByte() -ne -1) { throw 'Input changed during read.' }
    } finally { $stream.Dispose() }
    $start = 0
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xef -and
            $bytes[1] -eq 0xbb -and $bytes[2] -eq 0xbf) {
        if (-not $AllowBom) { throw 'JSON must be UTF-8 without a BOM.' }
        $start = 3
    }
    return $Utf8.GetString($bytes, $start, $bytes.Length - $start)
}

function Assert-Metadata([string]$Json, [string]$ExpectedTitle, [string]$ExpectedBody,
                         [bool]$CompareBody) {
    $trimmed = $Json.Trim()
    if (-not $trimmed.StartsWith('{') -or -not $trimmed.EndsWith('}')) {
        throw 'JSON must be one metadata object.'
    }
    $decoded = ConvertFrom-Json -InputObject $Json -ErrorAction Stop
    if ($null -eq $decoded -or $decoded -isnot [System.Management.Automation.PSCustomObject]) {
        throw 'JSON must be one metadata object.'
    }
    $name = $decoded.PSObject.Properties['name']
    if ($null -eq $name -or $name.Value -isnot [string] -or
            -not [string]::Equals($name.Value, $ExpectedTitle, [StringComparison]::Ordinal)) {
        throw 'Release title differs from the UTF-8 title source.'
    }
    if ($CompareBody) {
        $body = $decoded.PSObject.Properties['body']
        if ($null -eq $body -or $body.Value -isnot [string] -or
                -not [string]::Equals($body.Value, $ExpectedBody, [StringComparison]::Ordinal)) {
            throw 'Release notes differ from the UTF-8 notes source.'
        }
    }
}

# Relative paths should mean the caller's PowerShell filesystem directory,
# including after Set-Location; resolve existing sources literally.
$titlePath = (Resolve-Path -LiteralPath $TitleFile).ProviderPath
$title = Read-StrictUtf8 $titlePath 4096 $true
# Accept an ordinary text file with one final line ending, but otherwise do
# not silently normalize spaces or Unicode. Embedded line breaks are rejected.
$title = $title -replace '(?:\r\n|\n|\r)\z', ''
if ([string]::IsNullOrWhiteSpace($title) -or $title -match '[\p{Cc}\uFFFD\uFEFF]') {
    throw 'Title is empty or contains line breaks, controls, BOM or replacement glyph.'
}

$compareBody = $PSBoundParameters.ContainsKey('NotesFile')
$body = ''
if ($compareBody) {
    $notesPath = (Resolve-Path -LiteralPath $NotesFile).ProviderPath
    $body = Read-StrictUtf8 $notesPath (512 * 1024) $true
}
if ($PSCmdlet.ParameterSetName -eq 'Check') {
    $checkPath = (Resolve-Path -LiteralPath $CheckFile).ProviderPath
    $json = Read-StrictUtf8 $checkPath (4 * 1024 * 1024) $false
    Assert-Metadata $json $title $body $compareBody
    Write-Output 'Release metadata matches UTF-8 source exactly.'
    return
}

$metadata = [ordered]@{name=$title}
if ($compareBody) { $metadata['body'] = $body }
$json = ConvertTo-Json -InputObject $metadata -Depth 3 -Compress
$bytes = $Utf8.GetBytes($json)
if ($bytes.Length -gt (4 * 1024 * 1024)) { throw 'JSON exceeds size limit.' }
Assert-Metadata ($Utf8.GetString($bytes)) $title $body $compareBody

# No overwrite and no console/native-pipeline encoding dependency.
$destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputFile)
$stream = [System.IO.File]::Open($destination, [System.IO.FileMode]::CreateNew,
    [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
try {
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Flush($true)
} finally { $stream.Dispose() }
$persisted = Read-StrictUtf8 $destination (4 * 1024 * 1024) $false
if (-not [string]::Equals($persisted, $json, [StringComparison]::Ordinal)) {
    throw 'Stored JSON differs from generated UTF-8 JSON.'
}
Assert-Metadata $persisted $title $body $compareBody
Write-Output 'Validated UTF-8 release metadata JSON prepared; not published.'
