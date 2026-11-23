# Read-only inventory of the .build workspace.
#
# This script never deletes anything. It classifies top-level .build entries so a
# human can decide what to prune, and it reports the classes that must never be
# removed automatically (release packages, frozen evidence, native toolchains,
# audits and benchmark comparisons).
param(
    [string]$BuildRoot
)

$ErrorActionPreference = 'Stop'
$project = Split-Path $PSScriptRoot -Parent
if (-not $BuildRoot) { $BuildRoot = Join-Path $project '.build' }
$BuildRoot = [IO.Path]::GetFullPath($BuildRoot)
if (-not (Test-Path -LiteralPath $BuildRoot)) { throw "Build directory not found: $BuildRoot" }

# Patterns are matched against the entry name, longest-prefix first.
$keep = @(
    'releases', 'previous-packages', 'competitors',
    'comparison-*', 'common-media-comparison-*', 'benchmarks-v*',
    'native-*', '*-audit-*', '*frozen*',
    '*-evidence', '*-evidence-*', 'install-evidence', 'cli-evidence',
    'stream-evidence', 'crash-evidence', 'ntfs-evidence',
    'media-determinism-01', 'media-determinism-02', 'release-*'
)
$regenerable = @(
    'ext4-engine-*', 'ext4-initialization-*', 'ext4-fixtures-*',
    'resume-ui-*', 'local-checkpoints', 'media-determinism-tests',
    'flash-checkpoints-*', 'refs-checkpoints-*', 'apfs-checkpoints-*',
    'media-checkpoints-*', 'tests', 'obj', 'app-net8'
)

function Classify([string]$name) {
    foreach ($pattern in $keep) { if ($name -like $pattern) { return 'keep' } }
    foreach ($pattern in $regenerable) { if ($name -like $pattern) { return 'regenerable' } }
    return 'review'
}

$rows = @()
foreach ($entry in Get-ChildItem -LiteralPath $BuildRoot -Force -Directory) {
    $files = Get-ChildItem -LiteralPath $entry.FullName -Recurse -File -Force -ErrorAction SilentlyContinue
    $sum = ($files | Measure-Object -Property Length -Sum)
    $latest = ($files | Sort-Object LastWriteTime -Descending | Select-Object -First 1)
    $rows += [pscustomobject]@{
        Class = Classify $entry.Name
        GB = [math]::Round($sum.Sum / 1GB, 2)
        Files = $sum.Count
        LastWrite = if ($latest) { $latest.LastWriteTime.ToString('yyyy-MM-dd HH:mm') } else { '' }
        Name = $entry.Name
    }
}

$total = ($rows | Measure-Object -Property GB -Sum).Sum
Write-Output ('Build root: ' + $BuildRoot)
Write-Output ('Total: ' + $total + ' GB in ' + ($rows | Measure-Object).Count + ' entries')
foreach ($class in 'keep', 'regenerable', 'review') {
    $group = $rows | Where-Object { $_.Class -eq $class } | Sort-Object GB -Descending
    $sum = ($group | Measure-Object -Property GB -Sum).Sum
    Write-Output ''
    Write-Output ('--- ' + $class.ToUpperInvariant() + ' (' + $sum + ' GB) ---')
    if ($class -eq 'keep') { Write-Output 'Never delete automatically: release packages, frozen evidence, audits, native toolchains.' }
    if ($class -eq 'regenerable') { Write-Output 'Safe to regenerate, but delete only after explicit confirmation.' }
    if ($class -eq 'review') { Write-Output 'Unclassified: inspect before any action.' }
    $group | Format-Table -AutoSize Class, GB, Files, LastWrite, Name | Out-String -Width 140 | Write-Output
}

$receipt = Join-Path $BuildRoot ('build-usage-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '.json')
$rows | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $receipt -Encoding UTF8
Write-Output ('Receipt: ' + $receipt)
Write-Output 'No files were deleted.'
