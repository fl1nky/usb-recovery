# Release checklist

Every published build is tied to one tested commit. Do not publish from a dirty
tree, and do not reuse the previous release's assets.

## Before the tag

1. `git status --porcelain` is empty and `git rev-parse HEAD` is the commit you intend to release.
2. The CI workflows for that exact SHA completed successfully. Record the run ids, not just "green".
3. `scripts/build-app.ps1` succeeds locally (it compiles with `warnaserror+`).

## Package

1. Build the portable folder and the ZIP with the pinned external tools, licences and source bundle.
2. Write `SHA256SUMS.txt` next to the ZIP.
3. Keep the previous portable folder in `.build/previous-packages`; the packager enforces its backup budget.

## Prepare and verify release text (UTF-8)

Prepare an authoritative title in a one-line UTF-8 text file and, optionally,
the changelog body in a separate UTF-8 Markdown file. Keep these out of the
portable package. The offline helper creates a new, UTF-8 **without BOM** JSON
file, reopens it and verifies exact Unicode strings (including Cyrillic). It
never overwrites an existing file, contacts GitHub, reads credentials, creates
a tag or publishes a release.

```powershell
.\scripts\ReleaseMetadata.ps1 -TitleFile .build\release-title.txt -NotesFile .build\release-notes.md -OutputFile .build\release-text.json
.\scripts\ReleaseMetadata.ps1 -TitleFile .build\release-title.txt -NotesFile .build\release-notes.md -CheckFile .build\release-text.json
```

Omit `-NotesFile` to prepare or verify the title only. This file is only the text
part of metadata; it does not select a tag, a target commit or release visibility.
Publish manually, using the exact validated title/notes and the tested SHA.
For any authorized API workflow, preserve the JSON bytes, use
`application/json; charset=utf-8`, and do not pipe a PowerShell string through
a native program's default stdin. Do not copy a corrupted title back into the
authoritative source. A valid UTF-8 file can still contain previously damaged
text, so verification must compare with the original intended title.

After publishing, save the raw JSON response for the **specific tag** to a new
local file (public read-only example, replace the example tag with the actual one)
and check it against the same source. Explicitly verify tag/assets separately
as described below.

```powershell
curl.exe --fail --silent --show-error --output .build\release-response.json https://api.github.com/repos/fl1nky/usb-recovery/releases/tags/EXAMPLE_TAG
.\scripts\ReleaseMetadata.ps1 -TitleFile .build\release-title.txt -NotesFile .build\release-notes.md -CheckFile .build\release-response.json
```

On this machine, Windows PowerShell 5.1 has an ASCII native-pipe default; a
Cyrillic test string sent through native stdin was converted to question marks,
whereas PowerShell 7.7 preserved UTF-8. Older PowerShell HTTP defaults can also
be ASCII. These mechanisms are documented by Microsoft
([character encoding](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_character_encoding),
[HTTP request encoding](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/invoke-restmethod?view=powershell-7.4)).
The historical release publication command is not in this checkout, so the exact
past cause remains unverified. The fix avoids the lossy path regardless.

Run the same entirely offline regression under both shells:

```powershell
powershell.exe -NoProfile -NonInteractive -File .\tests\ReleaseMetadataTests.ps1
pwsh.exe -NoProfile -NonInteractive -File .\tests\ReleaseMetadataTests.ps1
```

18 assertions passed on each (Windows PowerShell 5.1.26100.10068 and PowerShell
7.7.0), with an explicitly ASCII native-pipe setting. The tests cover exact
Cyrillic/non-BMP title, notes line endings, quotes, BOM handling, strict encoding,
mismatched and malformed response, and no existing-output overwrite. No online
release transaction is performed during testing.

## Publish

1. Tag the tested SHA and push the tag.
2. The release asset name is stable: `USB-Recovery-Windows-x64.zip` plus `SHA256SUMS.txt`.
   The README links to `releases/latest/download/USB-Recovery-Windows-x64.zip`, which only resolves when the
   asset has exactly that name.
3. Verify after publishing, from a clean shell:

   ```powershell
   curl.exe -sSIL https://github.com/fl1nky/usb-recovery/releases/latest/download/USB-Recovery-Windows-x64.zip
   curl.exe -sSL  https://github.com/fl1nky/usb-recovery/releases/latest/download/SHA256SUMS.txt
   ```

   The first command must end in `200`, and the second must print the same digest as the local ZIP.

4. Confirm the tag points at the tested SHA:

   ```powershell
   git fetch --tags
   git rev-parse v<tag>
   ```

## Landing the documentation

If the README link or the release notes changed after the release was cut, land that documentation
commit on `main` **after** the asset exists; otherwise the direct link returns 404.

## Credentials

- Use a token from the environment (`GH_TOKEN`) or the `gh` CLI.
- Do not read GitHub credentials from the git credential helper in release scripts, and never print a token.
- Automation that needs a token must not be packaged: keep it outside the tracked tree.
