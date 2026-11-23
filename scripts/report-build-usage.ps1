# Read-only inventory of the .build workspace.
#
# This script never deletes anything. It classifies top-level .build entries so a
# human can decide what to prune, and it reports the classes that must never be
# removed automatically (release packages, frozen evidence, native toolchains,
# audits and benchmark comparisons).
param(
    [string]$BuildRoot,
    # Exact top-level entry names to remove. Never a wildcard. Without -Apply the
    # names are only validated and printed.
    [string[]]$Remove,
    [switch]$Apply,
    [int]$OlderThanDays = 0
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
if (-not $Remove) {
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

if (-not $Remove) {
    Write-Output 'No files were deleted.'
    return
}

# Explicit allowlist mode. Every name must exist, must not belong to the keep
# class, and must be older than the requested age. A receipt is written before
# anything is removed; nothing is deleted without -Apply.
$plan = @()
foreach ($name in $Remove) {
    if ($name -match '[\*\?\[\]]') { throw "Wildcards are not allowed: $name" }
    if ($name -match '[\\/:]') { throw "Only a top-level entry name is allowed: $name" }
    $entry = Get-Item -LiteralPath (Join-Path $BuildRoot $name) -ErrorAction SilentlyContinue
    if (-not $entry) { throw "Entry not found: $name" }
    $class = Classify $name
    if ($class -eq 'keep') { throw "Refusing to remove keep-forever entry: $name" }
    if ($OlderThanDays -gt 0) {
        $latest = (Get-ChildItem -LiteralPath $entry.FullName -Recurse -File -Force -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1)
        $stamp = if ($latest) { $latest.LastWriteTime } else { $entry.LastWriteTime }
        if ($stamp -gt (Get-Date).AddDays(-$OlderThanDays)) { throw "Entry is newer than $OlderThanDays days: $name" }
    }
    $files = Get-ChildItem -LiteralPath $entry.FullName -Recurse -File -Force -ErrorAction SilentlyContinue
    $plan += [pscustomobject]@{
        Name = $name
        Class = $class
        GB = [math]::Round((($files | Measure-Object -Property Length -Sum).Sum) / 1GB, 2)
        Files = ($files | Measure-Object).Count
    }
}

$plan | Format-Table -AutoSize | Out-String -Width 120 | Write-Output
if (-not $Apply) {
    Write-Output 'Dry run: nothing was deleted. Re-run with -Apply to remove exactly these entries.'
    return
}

$cleanupReceiptDir = Join-Path $BuildRoot 'cleanup-receipts'
New-Item -ItemType Directory -Path $cleanupReceiptDir -Force | Out-Null
$cleanupReceipt = Join-Path $cleanupReceiptDir ((Get-Date).ToString('yyyyMMdd-HHmmss') + '.json')
@{ schema = 1; requested = $Remove; older_than_days = $OlderThanDays; plan = $plan; utc = (Get-Date).ToString('o') } |
    ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $cleanupReceipt -Encoding UTF8
foreach ($item in $plan) {
    Remove-Item -LiteralPath (Join-Path $BuildRoot $item.Name) -Recurse -Force
    Write-Output ('Removed: ' + $item.Name)
}
Write-Output ('Receipt: ' + $cleanupReceipt)
