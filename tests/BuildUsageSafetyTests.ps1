param()
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Split-Path $PSScriptRoot -Parent))
$parent = [IO.Path]::GetFullPath((Join-Path $root '.build'))
if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent | Out-Null }
$comparison = [StringComparison]::OrdinalIgnoreCase
for ($dir = [IO.DirectoryInfo]::new($parent); $null -ne $dir; $dir = $dir.Parent) {
    if (((Get-Item -LiteralPath $dir.FullName -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Synthetic fixture parent is a reparse point.' }
}
$sandbox = [IO.Path]::GetFullPath((Join-Path $parent ('build-usage-guard-' + [Guid]::NewGuid().ToString('N'))))
if (-not $sandbox.StartsWith($parent+[IO.Path]::DirectorySeparatorChar,$comparison) -or (Test-Path -LiteralPath $sandbox)) { throw 'Unexpected synthetic fixture path.' }
$project = Join-Path $sandbox 'repo'
$build = Join-Path $project '.build'
$outside = Join-Path $sandbox 'outside'
$hooks = Join-Path $sandbox 'empty-hooks'
$scripts = Join-Path $project 'scripts'
foreach ($dir in @($project,$build,$outside,$hooks,$scripts)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
$registered = Join-Path $build 'registered'
$direct = Join-Path $build 'direct-link'
$nested = Join-Path $build 'nested'
$innerLink = Join-Path $nested 'link'
$receiptLink = Join-Path $build 'cleanup-receipts'
$checks = 0
function Check([bool]$value,[string]$message) {
    if (-not $value) { throw $message }
    $script:checks++
}
function GitFixture([string[]]$arguments) {
    & git -C $project -c ("core.hooksPath="+$hooks) -c 'user.email=synthetic@example.invalid' -c 'user.name=Guard Test' -c 'commit.gpgsign=false' @arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw ('Synthetic git command failed: '+($arguments -join ' ')) }
}
try {
    Copy-Item -LiteralPath (Join-Path $root 'scripts\report-build-usage.ps1') -Destination $scripts
    $tool = Join-Path $scripts 'report-build-usage.ps1'
    $witness = Join-Path $outside 'witness.txt'
    [IO.File]::WriteAllText($witness,'outside synthetic build')
    [IO.File]::WriteAllText((Join-Path $project 'seed.txt'),'local only')
    GitFixture @('init',("--template="+$hooks))
    GitFixture @('add','--','seed.txt')
    GitFixture @('commit','-m','synthetic worktree guard')
    GitFixture @('worktree','add','--detach',$registered,'HEAD')
    foreach ($name in @('safe','safe2','release-synthetic','nested','embedded-repo','review')) { New-Item -ItemType Directory -Path (Join-Path $build $name) | Out-Null }
    $safe = Join-Path $build 'safe'
    New-Item -ItemType Directory -Path (Join-Path $safe 'sub') | Out-Null
    [IO.File]::WriteAllBytes((Join-Path $safe 'sub\sample.bin'),[byte[]](3,5,7,9))
    [IO.File]::WriteAllText((Join-Path $build 'embedded-repo\.git'),'synthetic repository marker')
    New-Item -ItemType Junction -Path $direct -Target $outside | Out-Null
    New-Item -ItemType Junction -Path $innerLink -Target $outside | Out-Null
    function Assert-Denied([string[]]$names,[string]$reason,[string]$base=$build) {
        $blocked = $false
        try { & $tool -BuildRoot $base -Remove $names -Apply | Out-Null }
        catch { $blocked = $_.Exception.Message -like ('*'+$reason+'*') }
        Check $blocked ('Unsafe cleanup must fail for the specific reason: '+($names -join ',')+' / '+$reason)
        Check ((Get-Content -LiteralPath $witness -Raw) -eq 'outside synthetic build') 'Outside witness was touched.'
    }
    # Default listing must not traverse junctions, worktrees, review folders
    # or create receipts. Dry-run reports the exact requested regular tree.
    $before = @(Get-ChildItem -LiteralPath $build -Force).Count
    $report = (& $tool | Out-String)
    Check ($report.Contains('directory sizes not scanned') -and $report.Contains('No files were deleted or written.')) 'Default inventory is explicitly shallow/read-only.'
    Check ((Get-ChildItem -LiteralPath $build -Force).Count -eq $before) 'Inventory must not add files.'
    $dry = (& $tool -Remove @('safe') | Out-String)
    Check ($dry.Contains('Dry run:') -and (Test-Path -LiteralPath (Join-Path $safe 'sub\sample.bin'))) 'Dry run preserves requested files.'
    Check (-not (Test-Path -LiteralPath (Join-Path $build 'cleanup-receipts'))) 'No mutation in dry run.'
    Assert-Denied @('.') 'Invalid top-level name'
    Assert-Denied @('..') 'Invalid top-level name'
    Assert-Denied @('safe\sub') 'Invalid top-level name'
    Assert-Denied @('safe.') 'Invalid top-level name'
    Assert-Denied @('safe ') 'Invalid top-level name'
    Assert-Denied @('safe*') 'Invalid top-level name'
    Assert-Denied @('safe','SAFE') 'Duplicate requested entry'
    Assert-Denied @('safe','..') 'Invalid top-level name'
    Check (Test-Path -LiteralPath $safe) 'Entire input list is preflighted before any removal.'
    Assert-Denied @('release-synthetic') 'keep-forever'
    Assert-Denied @('child') 'inside a keep-forever directory' (Join-Path $build 'release-synthetic')
    Assert-Denied @('registered') 'registered Git worktree'
    Assert-Denied @('seed.txt') 'inside another registered worktree' $registered
    Assert-Denied @('witness.txt') 'BuildRoot must' $outside
    Assert-Denied @('direct-link') 'reparse point'
    Assert-Denied @('nested') 'reparse point'
    Assert-Denied @('embedded-repo') 'Git repository/worktree'
    Assert-Denied @('witness.txt') 'reparse point' $direct
    Check (-not (Test-Path -LiteralPath (Join-Path $build 'cleanup-receipts'))) 'Rejected plans cannot write cleanup receipts.'
    New-Item -ItemType Junction -Path $receiptLink -Target $outside | Out-Null
    Assert-Denied @('safe') 'reparse point'
    Check ((Get-ChildItem -LiteralPath $outside -Force).Count -eq 1 -and (Test-Path -LiteralPath $safe)) 'No external receipts and no deletion through a receipt junction.'
    [IO.Directory]::Delete($receiptLink,$false)
    & $tool -Remove @('safe') -Apply | Out-Null
    Check (-not (Test-Path -LiteralPath $safe)) 'Only explicitly owned synthetic tree was removed.'
    Check ((Test-Path -LiteralPath (Join-Path $build 'safe2')) -and (Test-Path -LiteralPath (Join-Path $registered 'seed.txt'))) 'Sibling and registered checkout preserved.'
    Check ((Get-ChildItem -LiteralPath (Join-Path $build 'cleanup-receipts') -File).Count -eq 1) 'Exactly one application receipt.'
    Check ((Get-Content -LiteralPath $witness -Raw) -eq 'outside synthetic build') 'Outside synthetic witness unchanged.'
    Write-Output "PASS BuildUsageSafetyTests: $checks checks on disposable local synthetic Git repository and junctions."
} finally {
    # Tear down only our own fixture; never traverse a junction. Remove its
    # synthetic links separately, unregister its local synthetic worktree, and
    # preserve the fixture on unexpected topology or cleanup failure.
    if ((Test-Path -LiteralPath $innerLink) -and (((Get-Item -LiteralPath $innerLink -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) { [IO.Directory]::Delete($innerLink,$false) }
    if ((Test-Path -LiteralPath $direct) -and (((Get-Item -LiteralPath $direct -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) { [IO.Directory]::Delete($direct,$false) }
    if ((Test-Path -LiteralPath $receiptLink) -and (((Get-Item -LiteralPath $receiptLink -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) { [IO.Directory]::Delete($receiptLink,$false) }
    if (Test-Path -LiteralPath (Join-Path $registered '.git')) { GitFixture @('worktree','remove',$registered) }
    # Leave only this small, explicitly synthetic fixture as inspectable test
    # evidence. No broad deletion is performed by the test teardown.
    Write-Output "Synthetic fixture: $sandbox"
}
