param(
    [Parameter(Mandatory=$true)]
    [string]$TestName,
    [string[]]$TestArguments
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$csc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$wpf = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\WPF'

$testFile = Join-Path $repo "tests\$TestName.cs"
if (-not (Test-Path $testFile)) {
    throw "Test file not found: $testFile"
}

$testBinDir = if ($TestName -eq 'TelegramUiTests') {
    # HelperClient launches an executable from its own runtime/tools path.
    # Keep this synthetic worker and archive separate from a real developer
    # bundle and from other or previously executed UI tests.
    Join-Path $repo ('.build\telegram-ui-' + [Guid]::NewGuid().ToString('N'))
} else { Join-Path $repo ".build\tests" }
if (-not (Test-Path $testBinDir)) {
    New-Item -ItemType Directory -Path $testBinDir -Force | Out-Null
}
$exe = Join-Path $testBinDir "$TestName.exe"

$refs = @(
    '/reference:System.IO.Compression.dll',
    '/reference:System.IO.Compression.FileSystem.dll',
    '/reference:System.Windows.Forms.dll',
    '/reference:System.Drawing.dll',
    '/reference:System.Web.Extensions.dll',
    '/reference:System.Runtime.WindowsRuntime.dll',
    '/reference:System.Xaml.dll',
    "/reference:$wpf\PresentationCore.dll",
    "/reference:$wpf\PresentationFramework.dll",
    "/reference:$wpf\WindowsBase.dll",
    "/reference:$wpf\WindowsFormsIntegration.dll"
)

$srcFiles = @(Get-ChildItem -LiteralPath "$repo\src" -Recurse -File -Filter '*.cs' | Select-Object -ExpandProperty FullName)

$extraSources = @()
# Shared typed-reflection helper. Suites that inspect internal product
# signatures need it in the same compilation unit.
$extraSources += (Join-Path $repo "tests\TestReflection.cs")
if ($TestName -in @('LongPathRecoveryTests', 'ContentQualityTests', 'DeepRecoveryTests', 'ModernRecoveryTests', 'FatCheckpointTests')) {
    $extraSources += (Join-Path $repo "tests\FilesystemRecoveryTests.cs")
}
if ($TestName -eq 'ArchiveTextProtocolAuditTests') {
    $extraSources += (Join-Path $repo "tests\ArchiveTextProtocolAuditFixture.cs")
}
if ($TestName -in @('ArchiveTextWorkflowTests', 'ArchiveTextUiTests', 'ArchiveTextPortableTests')) {
    $extraSources += (Join-Path $repo "tests\ArchiveTextProtocolFixture.cs")
}
if ($TestName -eq 'HelperCheckpointProtocolTests') {
    $extraSources += (Join-Path $repo "tests\HelperProtocolFixture.cs")
}
if ($TestName -eq 'TelegramPlatformUiTests') {
    $extraSources += (Join-Path $repo "tests\TelegramPlatformProtocolFixture.cs")
}
$args = @(
    '/nologo',
    '/codepage:65001',
    '/target:exe',
    "/out:$exe",
    "/main:$TestName",
    "/win32manifest:$repo\tests\test.manifest"
) + $refs + $srcFiles + $extraSources + @($testFile)

Write-Host "Compiling $TestName..."
& $csc $args
if ($LASTEXITCODE -ne 0) {
    throw "Compilation of $TestName failed with code $LASTEXITCODE"
}
Copy-Item (Join-Path $repo "src\Recovery\app.config") "$exe.config" -Force
if ($TestName -eq 'TelegramUiTests') {
    $workerDir = Join-Path $testBinDir 'tools\recovery-helper'
    New-Item -ItemType Directory -Path $workerDir -Force | Out-Null
    $worker = Join-Path $workerDir 'recovery-helper.exe'
    & $csc /nologo /target:exe /platform:x64 /warnaserror+ /codepage:65001 /reference:System.Web.Extensions.dll ("/out:$worker") (Join-Path $repo 'tests\TelegramUiProtocolFixture.cs')
    if ($LASTEXITCODE -ne 0) { throw 'Synthetic Telegram UI worker compilation failed.' }
}

# Fresh bounded fixture roots for standalone stress tests. Existing explicit
# -TestArguments still overrides these defaults.
$runArgs = @($repo)
if ($TestName -eq 'RecoveryRangeAllocationTests') {
    $runArgs = @(Join-Path $repo ('.build/range-' + [Guid]::NewGuid().ToString('N').Substring(0,8)))
}
if ($TestName -eq 'ResultsPreviewLayoutTests') {
    $runArgs = @(Join-Path $repo '.build/performance-ui/preview-layout')
}
# Checkpoint suites take (root, fixtures). Generate the same fixtures the CI
# harness makes, so a local run matches CI instead of failing on missing
# arguments. The directory is owned by this runner and regenerated each time.
$fixtureBuilders = @{
    'FatCheckpointTests'           = 'build_fat_checkpoint_fixtures.py'
    'ArchiveCheckpointTests'       = 'build_archive_checkpoint_fixtures.py'
    'FragmentedZipCheckpointTests' = 'build_fragmented_zip_checkpoint_fixtures.py'
    'NtfsRecordCheckpointTests'    = 'build_ntfs_record_checkpoint_fixtures.py'
    'MetadataRescueTests'          = 'build_ntfs_record_checkpoint_fixtures.py'
}
if ($fixtureBuilders.ContainsKey($TestName)) {
    $fixturePython = Join-Path $repo '.build\engine-env\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $fixturePython)) {
        throw "Fixture generation for $TestName needs $fixturePython"
    }
    $fixtureDirectory = Join-Path $repo ('.build\local-checkpoints\' + $TestName)
    if (Test-Path -LiteralPath $fixtureDirectory) { Remove-Item -LiteralPath $fixtureDirectory -Recurse -Force }
    Write-Host "Generating fixtures for $TestName..."
    & $fixturePython (Join-Path $repo ('tests\' + $fixtureBuilders[$TestName])) $fixtureDirectory
    if ($LASTEXITCODE -ne 0) { throw "Fixture generation for $TestName failed with code $LASTEXITCODE" }
    $runArgs = @($repo, $fixtureDirectory)
}
if ($TestName -eq 'DocumentMediaPreviewTests') {
    $runArgs += (Join-Path $repo 'tests\fixtures\document-media-preview\avc-aac.mp4')
}
if ($TestName -eq 'Ext4RecoveryTests') {
    $runArgs = @(
        (Join-Path $repo '.build\ext4-fixtures-current'),
        (Join-Path $repo ('.build\ext4-tests-' + [Guid]::NewGuid().ToString('N')))
    )
}
if ($TestName -eq 'ApfsRecoveryTests') {
    $runArgs = @(
        (Join-Path $repo '.build\apfs-fixtures-current'),
        (Join-Path $repo ('.build\apfs-tests-' + [Guid]::NewGuid().ToString('N')))
    )
}
if ($TestName -eq 'RefsRecoveryTests') {
    $runArgs = @(
        (Join-Path $repo '.build\refs-fixtures-current'),
        (Join-Path $repo ('.build\refs-tests-' + [Guid]::NewGuid().ToString('N')))
    )
}
if ($TestName -eq 'ArchiveSalvageTests') {
    $runArgs = @(Join-Path $repo '.build\archive-salvage-inputs-current')
}
if ($TestName -eq 'FragmentedZipRecoveryTests') {
    $runArgs = @(Join-Path $repo '.build\fragmented-zip-inputs-current')
}

if ($PSBoundParameters.ContainsKey('TestArguments')) {
    # `powershell -File` passes "a","b" as the single string "a,b", so split it.
    $runArgs = @()
    foreach ($entry in $TestArguments) { $runArgs += @($entry -split ',') }
}

Write-Host "Running $TestName..."
try {
    & $exe @runArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Test $TestName failed with exit code $LASTEXITCODE"
    }
} finally {
    if (Test-Path $exe) {
        Remove-Item $exe -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path "$exe.config") {
        Remove-Item "$exe.config" -Force -ErrorAction SilentlyContinue
    }
}
