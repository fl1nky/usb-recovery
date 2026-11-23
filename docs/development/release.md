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
