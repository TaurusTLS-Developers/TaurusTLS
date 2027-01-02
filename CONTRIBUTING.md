# Contributing to TaurusTLS

Thank you for contributing to TaurusTLS! Please review these guidelines before opening a pull request.

## General Contribution Rules

1. **Fork & branch:** Fork the repository and create a dedicated feature or fix branch from `main`.
2. **Demos submodule:** If you need the demo projects, clone with `--recursive` (or run `git submodule update --init --recursive demos`). Do not commit unrelated submodule pointer updates.
3. **Atomic commits:** Keep each commit focused on one logical change (or one group of linked changes across files). Include a short subject line and a brief body explaining what was changed, added, or removed. Signed commits (`git commit -S -s`) are encouraged.
4. **Coding standards:**
   - Follow existing Object Pascal style (`PascalCase` for classes and methods, `try...finally` for resource cleanup).
   - Keep changes minimal and compatible with both Delphi (RAD Studio) and Lazarus/Free Pascal whenever possible.
5. **Testing:** Build and run the DUnitX test suite for affected code. See [Tests/Readme.md](Tests/Readme.md) for test setup instructions.
6. **Licensing:** Contributions are accepted under TaurusTLS's dual license — the [Modified BSD License](Modified_BSD_LICENSE.md) and [MPL 1.1](LICENSE_MPL_1_1.txt).

## Auto-Generated Files (Strictly Restricted)

The following files and directories are generated automatically by [`versionmanager`](https://github.com/TaurusTLS-Developers/versionmanager), an open-source tool that you can use via [precompiled releases](https://github.com/TaurusTLS-Developers/versionmanager/releases) or compile from source locally:

- `Packages/` (all Delphi `.dproj`, `.dpk`, `.groupproj`, and Lazarus `.lpk` and auto-generated `.pas` files)
- `Source/TaurusTLS_Vers.inc`
- `version.txt`
- `TaurusTLS_Developers.TaurusTLS.dspec`

### What Is NOT Accepted

- **Do not** commit IDE-generated or manually edited changes to any file listed above.
- **Do not** add unexpected files (such as helper scripts, local configs, or build outputs) inside `Packages/`.
- Do **not** edit `version.ini` in routine feature or bug-fix PRs — version bumps are handled by maintainers during releases.

The **Check Generated Files** GitHub Actions workflow runs on pull requests and will fail if it detects outdated, manually modified, or unexpected files under `Packages/`.

### If Your IDE Modified `Packages/`

Discard accidental IDE edits before committing:

```text
git checkout -- Packages/
```

### Local IDE Settings (Without Modifying Tracked Packages)

Do not edit tracked `.dproj` or `.lpk` files just to customize your local build environment:

- **RAD Studio / Delphi — Option Sets (`*.optset`):**
  Save your local search paths, compiler flags, or defines into an external `.optset` file (**Project → Options → Save...**; `*.optset` is ignored by `.gitignore`). You can apply it locally via **Project → Options → Apply...** or **Build Configurations → Apply Option Set** (remember to run `git checkout -- Packages/` before committing if RAD Studio modifies a `.dproj` file to store the reference).
  See the official Embarcadero documentation: [Option Sets](https://docwiki.embarcadero.com/RADStudio/en/Option_Sets) and [Creating and Applying Option Sets](https://docwiki.embarcadero.com/RADStudio/en/Creating_and_Applying_Option_Sets).

- **Lazarus — Additions and Overrides:**
  In your **own** application project, open **Project → Project Options → Compiler Options → Additions and Overrides** to apply custom compiler flags, defines, macros (such as `LCLWidgetType`), or output settings to dependent packages (including `TaurusTLSRT` / `TaurusTLSDsgn` or `*`) without modifying the tracked `.lpk` files.
  See the official Lazarus documentation: [IDE Window: Compiler Options — Additions and Overrides](https://wiki.freepascal.org/IDE_Window:_Compiler_Options#Additions_and_Overrides).

### How to Regenerate Files When Needed

If your PR adds, removes, or renames units, or updates `config/` or `templates/`, regenerate the managed files using one of these methods (in order of preference):

1. **GitHub Actions (primary / recommended):** Run the **Sync Generated Files** workflow manually from the **Actions** tab (on your branch or your fork).
2. **Helper scripts (secondary):** From the **repository root**, run:
   - PowerShell: `.\Scripts\regenerate-packages.ps1`
   - Windows CMD: `.\Scripts\regenerate-packages.cmd`

   The helper scripts read `config/versionmanager-tool.env`, automatically download the exact pinned `versionmanager` release, verify its SHA-256 checksum, and cache it locally (pass `-NoDownload` to use a binary from `PATH`, or `-VersionManager <path>` to use a custom build).
3. **Direct `versionmanager` CLI (last option):** [`versionmanager`](https://github.com/TaurusTLS-Developers/versionmanager) is an open-source tool — download a [precompiled binary](https://github.com/TaurusTLS-Developers/versionmanager/releases) or compile it from source, then run from the **repository root**:
   ```text
   versionmanager generate -w . -c config/versionmanager.ini
   ```

The single pinned `versionmanager` version and SHA-256 checksums shared by all workflows and helper scripts live in `config/versionmanager-tool.env`.

For full details on configuring targets and templates, see the [VersionManager documentation](https://github.com/TaurusTLS-Developers/versionmanager).
