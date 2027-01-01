<div align="center">

# USB Recovery

**Open-source file recovery for Windows.**<br>
Recover from drives and disk images, inspect surviving local Telegram data, and verify what was recovered.

[Download Windows x64](https://github.com/fl1nky/usb-recovery/releases/latest/download/USB-Recovery-Windows-x64.zip) · [Releases](https://github.com/fl1nky/usb-recovery/releases) · [Русский](README.ru.md)

Windows x64 · Portable ZIP · Public beta · AGPL-3.0

</div>

---

## What USB Recovery does

| Recovery workflow | Description |
| --- | --- |
| Disk imaging and scanning | Work from a copy of the drive wherever possible; inspect disk images and search surviving file data. |
| File recovery | Filesystem-based recovery and signature scanning, including supported photo, video, document and archive formats. |
| Media inspection | Preview recovered candidates and export selected files to a separate destination. |
| Local Telegram analysis | Search supported, already accessible local databases, backups or exported files. Not cloud or phone unlocking. |
| Evidence and reports | Record source and integrity information where supported; distinguish partial candidates, readable files and hash-verified originals. |

Support varies by format and version. Metadata recognition does not mean every deleted file can be recovered.

## Get started

1. Download the [latest portable ZIP](https://github.com/fl1nky/usb-recovery/releases/latest/download/USB-Recovery-Windows-x64.zip).
2. Extract **the entire archive**, then launch `USB-Recovery.exe`. No separate Python installation is needed for the packaged release.
3. Go to **Drives & Images / «Флешки и образы»**. Select a disk or image and choose an output folder on a **different physical disk**.
4. Choose a recovery mode, start the scan, preview the results and export the selected files.

> **Important:** Stop writing to a drive before attempting recovery. Never export recovered files to the source device. Overwritten data may be unrecoverable; a preview is not proof of an intact original.

## Development

The project is under active development. The downloadable release and the development branch are distinct; new branch changes are not automatically included in the ZIP.

- [Development branch](https://github.com/fl1nky/usb-recovery/tree/feat/dot-native-performance-20261229)
- [Changelog](https://github.com/fl1nky/usb-recovery/blob/feat/dot-native-performance-20261229/CHANGELOG.md)
- [Competitive roadmap and evaluation](https://github.com/fl1nky/usb-recovery/blob/feat/dot-native-performance-20261229/docs/development/competitive-deep-research-ru.md)
- [Roadmap: status, evidence and estimates](docs/development/roadmap-progress-ru.md) (Russian)
- [Agent instructions](AGENTS.md) · [Agent runbook](docs/development/agent-runbook-ru.md) · [Actionable work queue](docs/development/work-queue-ru.md) (Russian)
- [Graphify: local code map for developers](https://github.com/fl1nky/usb-recovery/blob/feat/dot-native-performance-20261229/docs/development/graphify.md)

**Validation:** controlled and synthetic recovery fixtures, byte hashes, regression tests and scoped performance measurements. Real-device coverage and independent comparisons are still being expanded. No claim of universal recovery, superiority over all competitors or certified forensic compliance is made.

## Documentation

[Quick start](docs/guides/quick-start.md) · [Recovery methods](docs/guides/recovery.md) · [Media and Telegram](docs/guides/media-and-telegram.md) · [Storage formats](docs/guides/storage.md) · [Forensic images](docs/guides/forensic-images.md)

[Build and tests](docs/development/build.md) · [Contributing](CONTRIBUTING.md) · [AGPL-3.0 license](LICENSE)
