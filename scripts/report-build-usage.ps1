# Inventory of this checkout's .build workspace. Listing and dry-run modes
# inspect metadata only and make no changes. Actual removal is restricted to
# explicitly named, validated, non-worktree entries with -Apply.
param(
    [string]$BuildRoot,
    # Exact top-level entry names to remove. Never a wildcard. Without -Apply the
    # names are only validated and printed.
    [string[]]$Remove,
    [switch]$Apply,
    [int]$OlderThanDays = 0
)

$ErrorActionPreference = 'Stop'
$project = [IO.Path]::GetFullPath((Split-Path $PSScriptRoot -Parent))
$projectBuild = [IO.Path]::GetFullPath((Join-Path $project '.build'))
if (-not $BuildRoot) { $BuildRoot = $projectBuild }
$BuildRoot = [IO.Path]::GetFullPath($BuildRoot).TrimEnd([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar)
$comparison = [StringComparison]::OrdinalIgnoreCase
function Is-Within([string]$path,[string]$directory) {
    return $path.Equals($directory,$comparison) -or $path.StartsWith($directory + [IO.Path]::DirectorySeparatorChar,$comparison)
}
function Assert-NoReparse([string]$path) {
    $item = Get-Item -LiteralPath $path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Refusing reparse point: $path" }
    return $item
}
function Assert-DirectoryChain([string]$path) {
    for ($dir = [IO.DirectoryInfo]::new($path); $null -ne $dir; $dir = $dir.Parent) {
        $item = Assert-NoReparse $dir.FullName
        if (-not $item.PSIsContainer) { throw "Not a directory: $($dir.FullName)" }
    }
}
if (-not (Is-Within $BuildRoot $projectBuild)) { throw 'BuildRoot must be this checkout .build or a subdirectory of it.' }
if (-not (Test-Path -LiteralPath $BuildRoot -PathType Container)) { throw "Build directory not found: $BuildRoot" }
Assert-DirectoryChain $BuildRoot
if ($OlderThanDays -lt 0) { throw 'OlderThanDays must not be negative.' }

function Worktree-Paths {
    # Do not silently drop registered worktrees when Git cannot be queried.
    # Windows path components cannot contain line breaks; using porcelain
    # keeps paths with spaces intact and avoids parsing branch display text.
    $lines = @(& git -C $project -c core.quotepath=false worktree list --porcelain)
    if ($LASTEXITCODE -ne 0) { throw 'Cannot verify registered Git worktrees.' }
    $paths = @()
    foreach ($line in $lines) {
        if ($line.StartsWith('worktree ',[StringComparison]::Ordinal)) {
            $path = $line.Substring(9)
            if (-not [IO.Path]::IsPathRooted($path) -or $path.StartsWith('"')) { throw 'Unrecognized worktree path; aborting cleanup.' }
            $paths += [IO.Path]::GetFullPath($path).TrimEnd([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar)
        }
    }
    if (-not $paths.Count) { throw 'No Git worktree identity found.' }
    return $paths
}
$worktrees = @(Worktree-Paths)
foreach ($tree in $worktrees) {
    if ((Is-Within $tree $projectBuild) -and (Is-Within $BuildRoot $tree)) {
        throw 'BuildRoot is inside another registered worktree. Run that worktree own cleanup script.'
    }
}
for ($dir = [IO.DirectoryInfo]::new($BuildRoot); $null -ne $dir -and (Is-Within $dir.FullName $projectBuild); $dir = $dir.Parent) {
    if (Test-Path -LiteralPath (Join-Path $dir.FullName '.git')) { throw "BuildRoot is inside another Git repository: $($dir.FullName)" }
}
function Contains-Worktree([string]$path) {
    foreach ($tree in $worktrees) { if (Is-Within $tree $path) { return $true } }
    return $false
}

# Patterns are matched against the entry name, longest-prefix first.
$keep = @(
    'releases', 'previous-packages', 'competitors',
    'comparison-*', 'common-media-comparison-*', 'benchmarks-v*',
    'native-*', 'audit-*', '*-audit-*', '*frozen*',
    '*-evidence', '*-evidence-*', 'install-evidence', 'cli-evidence',
    'stream-evidence', 'crash-evidence', 'ntfs-evidence',
    '*-evidence.*', '*-holdout-*', '*-paired-*', '*-proof-*',
    'media-determinism-01', 'media-determinism-02', 'release-*', 'cleanup-receipts'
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
if ($Remove) {
    for ($dir = [IO.DirectoryInfo]::new($BuildRoot); $null -ne $dir -and -not $dir.FullName.Equals($projectBuild,$comparison); $dir = $dir.Parent) {
        if ((Classify $dir.Name) -eq 'keep') { throw "BuildRoot is inside a keep-forever directory: $($dir.FullName)" }
    }
}
function Assert-ChildName([string]$name) {
    if ([string]::IsNullOrWhiteSpace($name) -or $name -in @('.','..','.git') -or
        $name.Trim() -ne $name -or $name.EndsWith('.') -or
        $name.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0 -or
        $name -match '[\*\?\[\]\\/:]') { throw "Invalid top-level name: $name" }
    $path = [IO.Path]::GetFullPath((Join-Path $BuildRoot $name))
    if ($path.Equals($BuildRoot,$comparison) -or
        -not ([IO.Path]::GetDirectoryName($path).Equals($BuildRoot,$comparison))) { throw "Entry escaped build directory: $name" }
    $entry = Assert-NoReparse $path
    if (-not $entry.FullName.Equals($path,$comparison) -or -not $entry.Name.Equals($name,$comparison)) {
        throw "Entry is not the exact requested child: $name"
    }
    if (Contains-Worktree $path) { throw "Refusing registered Git worktree or its parent: $name" }
    if ((Classify $name) -eq 'keep') { throw "Refusing to remove keep-forever entry: $name" }
    return $path
}

# Deliberately no Get-ChildItem -Recurse. Visit only an explicitly named tree,
# validate every descendant before allowing any deletion, and reject even
# nested junctions and repositories (including an unregistered .git marker).
function Inspect-Tree([string]$path) {
    Assert-DirectoryChain $BuildRoot
    $queue = [Collections.Generic.Queue[string]]::new()
    $directories = [Collections.Generic.List[string]]::new()
    $files = [Collections.Generic.List[string]]::new()
    [long]$bytes = 0
    $latest = [DateTime]::MinValue
    $queue.Enqueue($path)
    while ($queue.Count) {
        $current = $queue.Dequeue()
        if ($current.Equals($BuildRoot,$comparison) -or -not (Is-Within $current $BuildRoot)) { throw "Entry escaped build directory: $current" }
        $item = Assert-NoReparse $current
        if ($item.Name -eq '.git' -or (Contains-Worktree $item.FullName)) { throw "Refusing Git repository/worktree: $current" }
        if ($item.LastWriteTimeUtc -gt $latest) { $latest = $item.LastWriteTimeUtc }
        if ($item.PSIsContainer) {
            Assert-DirectoryChain $item.FullName
            $directories.Add($item.FullName)
            foreach ($child in (Get-ChildItem -LiteralPath $item.FullName -Force)) { $queue.Enqueue($child.FullName) }
        } else {
            $files.Add($item.FullName)
            $bytes += [long]$item.Length
        }
        if ($files.Count + $directories.Count + $queue.Count -gt 1000000) { throw 'Cleanup metadata limit exceeded.' }
    }
    if ($OlderThanDays -gt 0 -and $latest -gt [DateTime]::UtcNow.AddDays(-$OlderThanDays)) {
        throw "Entry is newer than $OlderThanDays days: $path"
    }
    return [pscustomobject]@{ Bytes=$bytes; Files=$files; Directories=$directories; Latest=$latest }
}

function Remove-VerifiedTree([object]$inventory) {
    # Use non-recursive removal of the preflighted entries. A new unexpected
    # descendant makes Directory.Delete fail instead of silently deleting it.
    # Recheck parent paths immediately before each individual removal.
    foreach ($path in $inventory.Files) {
        Assert-DirectoryChain ([IO.Path]::GetDirectoryName($path))
        $item = Assert-NoReparse $path
        if ($item.PSIsContainer -or $item.Name -eq '.git' -or -not (Is-Within $item.FullName $BuildRoot)) {
            throw "Entry changed during cleanup: $path"
        }
        # File.Delete will not delete a directory that replaced this file
        # after validation, and it does not recurse.
        [IO.File]::Delete($path)
    }
    for ($i = $inventory.Directories.Count-1; $i -ge 0; $i--) {
        $path = $inventory.Directories[$i]
        Assert-DirectoryChain $path
        if ($path.Equals($BuildRoot,$comparison) -or -not (Is-Within $path $BuildRoot)) { throw "Directory escaped build root: $path" }
        [IO.Directory]::Delete($path,$false)
    }
}

$rows = @()
if (-not $Remove) {
    foreach ($entry in Get-ChildItem -LiteralPath $BuildRoot -Force) {
        $protected = (Contains-Worktree $entry.FullName) -or (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)
        $rows += [pscustomobject]@{
            Class = if ($protected) { 'keep' } else { Classify $entry.Name }
            Bytes = if ($entry.PSIsContainer -or $protected) { $null } else { $entry.Length }
            GB = if ($entry.PSIsContainer -or $protected) { $null } else { [math]::Round($entry.Length / 1GB, 2) }
            Files = if ($entry.PSIsContainer -or $protected) { $null } else { 1 }
            LastWrite = $entry.LastWriteTime.ToString('yyyy-MM-dd HH:mm')
            Name = $entry.Name
        }
    }
}

Write-Output ('Build root: ' + $BuildRoot)
if (-not $Remove) {
    [long]$total = ($rows | Measure-Object -Property Bytes -Sum).Sum
    Write-Output ('Top-level measured files: ' + $total + ' bytes in ' + ($rows | Measure-Object).Count + ' entries; directory sizes not scanned.')
    foreach ($class in 'keep', 'regenerable', 'review') {
        $group = $rows | Where-Object { $_.Class -eq $class } | Sort-Object Bytes -Descending
        [long]$sum = ($group | Measure-Object -Property Bytes -Sum).Sum
        Write-Output ''
        Write-Output ('--- ' + $class.ToUpperInvariant() + ' (' + $sum + ' bytes of measured files) ---')
        if ($class -eq 'keep') { Write-Output 'Never delete automatically: release packages, frozen evidence, audits, native toolchains.' }
        if ($class -eq 'regenerable') { Write-Output 'Safe to regenerate, but delete only after explicit confirmation.' }
        if ($class -eq 'review') { Write-Output 'Unclassified: inspect before any action.' }
        $group | Format-Table -AutoSize Class, Bytes, Files, LastWrite, Name | Out-String -Width 140 | Write-Output
    }
    Write-Output 'No files were deleted or written. Use an exact -Remove list to measure chosen entries without deleting.'
    return
}

# Explicit allowlist mode. Every name must exist, must not belong to the keep
# class, and must be older than the requested age. A receipt is written before
# anything is removed; nothing is deleted without -Apply.
$plan = @()
$seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($name in $Remove) {
    if (-not $seen.Add($name)) { throw "Duplicate requested entry: $name" }
    $path = Assert-ChildName $name
    $measured = Inspect-Tree $path
    $plan += [pscustomobject]@{
        Name = $name
        Class = Classify $name
        Bytes = $measured.Bytes
        GB = [math]::Round($measured.Bytes / 1GB, 2)
        Files = $measured.Files.Count
    }
}

$plan | Format-Table -AutoSize | Out-String -Width 120 | Write-Output
if (-not $Apply) {
    Write-Output 'Dry run: nothing was deleted. Re-run with -Apply to remove exactly these entries.'
    return
}

$cleanupReceiptDir = Join-Path $BuildRoot 'cleanup-receipts'
Assert-DirectoryChain $BuildRoot
if (Contains-Worktree $cleanupReceiptDir) {
    throw 'Cleanup receipt directory is a Git repository/worktree.'
}
if (Test-Path -LiteralPath $cleanupReceiptDir) {
    Assert-DirectoryChain $cleanupReceiptDir
    if (Test-Path -LiteralPath (Join-Path $cleanupReceiptDir '.git')) { throw 'Cleanup receipt directory is a Git repository/worktree.' }
}
else { New-Item -ItemType Directory -Path $cleanupReceiptDir | Out-Null }
$cleanupReceipt = Join-Path $cleanupReceiptDir ((Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N') + '.json')
$receiptData = @{ schema = 1; requested = $Remove; older_than_days = $OlderThanDays; plan = $plan; utc = (Get-Date).ToString('o') } | ConvertTo-Json -Depth 4
$receiptBytes = [Text.Encoding]::UTF8.GetBytes($receiptData)
Assert-DirectoryChain $cleanupReceiptDir
$receiptFile = [IO.FileStream]::new($cleanupReceipt,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try { $receiptFile.Write($receiptBytes,0,$receiptBytes.Length); $receiptFile.Flush($true) }
finally { $receiptFile.Dispose() }
foreach ($item in $plan) {
    $worktrees = @(Worktree-Paths)
    $path = Assert-ChildName $item.Name
    $inventory = Inspect-Tree $path
    if ($inventory.Bytes -ne $item.Bytes -or $inventory.Files.Count -ne $item.Files) { throw "Entry changed after preflight: $($item.Name)" }
    Remove-VerifiedTree $inventory
    Write-Output ('Removed: ' + $item.Name)
}
Write-Output ('Receipt: ' + $cleanupReceipt)
