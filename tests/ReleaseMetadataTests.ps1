# Offline regression. Run this same ASCII-only script under both PS 5.1 and PS 7.
$ErrorActionPreference = 'Stop'
# Simulate the legacy, lossy native-pipe default even in PowerShell 7.
$OutputEncoding = [System.Text.Encoding]::ASCII
Set-StrictMode -Version Latest
$helper = Join-Path (Split-Path $PSScriptRoot -Parent) 'scripts\ReleaseMetadata.ps1'
$utf8 = [System.Text.UTF8Encoding]::new($false, $true)
$tempPath = Join-Path ([System.IO.Path]::GetTempPath()) ('release-metadata-test-'+[Guid]::NewGuid().ToString('N'))
$directory = [System.IO.Directory]::CreateDirectory($tempPath)
$files = New-Object System.Collections.Generic.List[string]
$count = 0

function New-TestPath([string]$Name) {
    $path = Join-Path $directory.FullName $Name
    $files.Add($path)
    return $path
}
function Check([bool]$Condition, [string]$Description) {
    if (-not $Condition) { throw ('FAIL: ' + $Description) }
    $script:count++
}
function Expect-Failure([scriptblock]$Action, [string]$Description) {
    $failed = $false
    try { & $Action | Out-Null } catch { $failed = $true }
    Check $failed $Description
}
function Write-Text([string]$Path, [string]$Text) {
    [System.IO.File]::WriteAllBytes($Path, $utf8.GetBytes($Text))
}
function Fingerprint([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash
}

try {
    # "USB Recovery [em dash] Test [Yo] [non-BMP]" with independent code points.
    $expectedTitle = 'USB Recovery ' + [char]0x2014 + ' ' +
        (-join (0x0422,0x0435,0x0441,0x0442,0x0020,0x0401 | ForEach-Object {[char]$_})) +
        ' ' + [char]::ConvertFromUtf32(0x1f680)
    $expectedBody = '# ' + $expectedTitle + "`r`n" + '"quoted" \ value' + "`n"
    $title = New-TestPath 'title.txt'
    $notes = New-TestPath 'notes.md'
    $output = New-TestPath 'metadata.json'
    $noNotes = New-TestPath 'name-only.json'
    $tampered = New-TestPath 'damaged.json'
    $badTitle = New-TestPath 'bad-title.txt'
    $badOutput = New-TestPath 'must-not-write.json'

    # A title source saved as UTF-8-BOM in WinPS is legal; output must be BOMless.
    [System.IO.File]::WriteAllBytes($title,
        ([byte[]](0xef,0xbb,0xbf) + $utf8.GetBytes($expectedTitle + "`r`n")))
    Write-Text $notes $expectedBody
    $titleHash = Fingerprint $title
    $notesHash = Fingerprint $notes

    & $helper -TitleFile $title -NotesFile $notes -OutputFile $output | Out-Null
    $raw = [System.IO.File]::ReadAllBytes($output)
    Check ($raw[0] -eq [byte][char]'{') 'prepared JSON must be UTF-8 without BOM'
    $decoded = ConvertFrom-Json -InputObject ($utf8.GetString($raw))
    Check ([string]::Equals($decoded.name, $expectedTitle, [StringComparison]::Ordinal)) 'exact Cyrillic and non-BMP title'
    Check ([string]::Equals($decoded.body, $expectedBody, [StringComparison]::Ordinal)) 'notes with CRLF, LF, quotes and slash'
    & $helper -TitleFile $title -NotesFile $notes -CheckFile $output | Out-Null
    Check ($true) 'matching persisted metadata check succeeds'
    Check ((Fingerprint $title) -eq $titleHash -and (Fingerprint $notes) -eq $notesHash) 'input files unchanged'

    $outHash = Fingerprint $output
    Expect-Failure { & $helper -TitleFile $title -NotesFile $notes -OutputFile $output } 'existing output must not be overwritten'
    Check ((Fingerprint $output) -eq $outHash) 'existing output unchanged'

    & $helper -TitleFile $title -OutputFile $noNotes | Out-Null
    $decoded = ConvertFrom-Json -InputObject ($utf8.GetString([System.IO.File]::ReadAllBytes($noNotes)))
    Check ($null -eq $decoded.PSObject.Properties['body']) 'optional body omitted, not emptied'
    & $helper -TitleFile $title -CheckFile $noNotes | Out-Null

    Write-Text $tampered ('{"name":"USB Recovery ????","body":"anything"}')
    Expect-Failure { & $helper -TitleFile $title -CheckFile $tampered } 'lossy question marks rejected by exact comparison'
    Write-Text $tampered (ConvertTo-Json -InputObject @{name=$expectedTitle;body='different'} -Compress)
    Expect-Failure { & $helper -TitleFile $title -NotesFile $notes -CheckFile $tampered } 'notes mismatch rejected'
    Write-Text $tampered ('[' + (ConvertTo-Json -InputObject @{name=$expectedTitle} -Compress) + ']')
    Expect-Failure { & $helper -TitleFile $title -CheckFile $tampered } 'JSON array not valid metadata'
    Write-Text $tampered (ConvertTo-Json -InputObject @{name=$expectedTitle;body=$expectedBody;tag_name='synthetic';id=123} -Compress)
    & $helper -TitleFile $title -NotesFile $notes -CheckFile $tampered | Out-Null
    Check ($true) 'matching API-shaped response with extra fields accepted'
    [System.IO.File]::WriteAllBytes($tampered, [byte[]](0xc3,0x28))
    Expect-Failure { & $helper -TitleFile $title -CheckFile $tampered } 'malformed UTF-8 JSON rejected'

    [System.IO.File]::WriteAllBytes($badTitle, [byte[]](0xc3,0x28))
    Expect-Failure { & $helper -TitleFile $badTitle -OutputFile $badOutput } 'malformed UTF-8 title rejected'
    Write-Text $badTitle ('bad'+[char]0xfffd)
    Expect-Failure { & $helper -TitleFile $badTitle -OutputFile $badOutput } 'replacement glyph rejected'
    Write-Text $badTitle "bad`nline"
    Expect-Failure { & $helper -TitleFile $badTitle -OutputFile $badOutput } 'embedded linebreak rejected'
    [System.IO.File]::WriteAllBytes($badTitle, [byte[]](0xff,0xfe,0x41,0x00))
    Expect-Failure { & $helper -TitleFile $badTitle -OutputFile $badOutput } 'UTF-16 is not UTF-8'
    Check (-not (Test-Path -LiteralPath $badOutput)) 'invalid inputs create no output'
    Write-Output ("PASS: $count assertions (PowerShell " + $PSVersionTable.PSVersion + ')')
} finally {
    # No recursive deletion: only these generated fixture filenames, then the
    # empty uniquely created test directory. Other files are never removed.
    foreach($path in $files) {
        if ([System.IO.File]::Exists($path)) { [System.IO.File]::Delete($path) }
    }
    [System.IO.Directory]::Delete($directory.FullName, $false)
}
