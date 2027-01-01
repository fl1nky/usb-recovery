# Contributing to USB Recovery

**Для нового агента:** начните с [AGENTS.md](AGENTS.md) (рабочая копия, безопасность, владение файлами, тесты), затем возьмите один ID из [плана](docs/development/roadmap-progress-ru.json). [Памятка координатора](docs/development/agent-runbook-ru.md) содержит шаблон задания и отчёта. Команды для Windows и карта кода приведены ниже.

Build the Windows application from the repository root using PowerShell and the .NET Framework 4.8 compiler.

```powershell
.\scripts\build-app.ps1
.\tests\run_test.ps1 RecoveryRestartTests
```

The application is written to `.build\app\USB-Recovery.exe`. The restart test uses generated files. A portable release also includes external engines, their dependencies and licenses.

## Find the code

| If you are changing | Start here |
|---|---|
| Scan order, retry or cancellation | [RecoveryPipeline](src/Recovery/Recovery/RecoveryPipeline.cs) and [session persistence](src/Recovery/Recovery/RecoverySession.cs) |
| PhotoRec arguments, process lifetime or scan completion | [PhotoRecRunner](src/Recovery/Recovery/Engines/PhotoRecRunner.cs) and its [integration test](tests/PhotoRecRunnerTests.cs) |
| NTFS record and stream recovery | [Native component build and validation](docs/development/native-ntfs-build.md) |
| Another engine, the UI or export | [Architecture map](docs/development/architecture.md) |

### Optional code map (Graphify)

For cross-module work, use the [local, code-only Graphify workflow](docs/development/graphify.md). Check the committed graph revision before a query; rebuild only when stale. Follow the reported file/line evidence back to source, then use measured profiles and regression tests to choose optimizations. Graph connectivity is not runtime cost. No global agent configuration, hooks or production dependency is needed.

To run the PhotoRec integration test on a fresh checkout, restore the pinned tools using Python 3.12+ and run the test at your current Windows privilege level.

```powershell
python scripts/bootstrap-build.py --native-only
$env:__COMPAT_LAYER = 'RunAsInvoker'
.\tests\run_test.ps1 PhotoRecRunnerTests
```

### Checkpoint suites

The checkpoint suites take a work directory and a generated fixture directory. `run_test.ps1` creates those fixtures itself with `.build\engine-env\Scripts\python.exe`, so the local command matches the CI harness:

```powershell
.\tests\run_test.ps1 FatCheckpointTests
.\tests\run_test.ps1 ArchiveCheckpointTests
.\tests\run_test.ps1 FragmentedZipCheckpointTests
.\tests\run_test.ps1 NtfsRecordCheckpointTests
.\tests\run_test.ps1 RecoverySignatureContractTests
```

Fixtures are written under `.build\local-checkpoints\<Suite>` and regenerated on every run. `RecoverySignatureContractTests` guards the internal signatures these suites reach through reflection; if a product signature changes, it fails with the expected and the actual parameter list.

### Privileges

The application manifest requests `asInvoker`: the program never raises UAC by itself. Image and recovered-file analysis runs at the normal privilege level. Two paths need an administrator:

- reading a physical drive (`\\.\PhysicalDriveN`), and
- the PhotoRec content search.

Without elevation these methods are recorded as `skipped_requires_admin` in `scan-stages.json` and in the session, and the UI says so before the run; the rest of the scan continues. Start the program from an elevated prompt (or accept the offered elevated window) to use them.

## Submit a change

Describe the input that used to fail and how someone can reproduce the result. For recovery changes, include the expected file contents or SHA256 and the result of an interrupted run. Use a small generated image or a redistributable fixture. Keep personal data, recovered files and generated builds out of Git.

For performance or competitor claims, record the versions, settings, reference files and results on the same images. Existing comparisons include the scope of each experiment. [Comparison reports](docs/guides/comparison.md)

Windows packaging moves the current portable folder into `.build/previous-packages`.
Before staging another build, the packager checks that the current folder, archived
packages and leftover staging files together fit the 2 GiB backup budget. If the
check fails, review those folders. To select a different budget, run
`.\scripts\package.ps1 -MaximumPreviousPackageBytes 4GB`.
