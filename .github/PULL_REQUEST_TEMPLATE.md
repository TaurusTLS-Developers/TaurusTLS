<!-- Briefly describe what changed and why. For related issues, use "Fixes #<number>". -->

---

<!-- Remove the "Test Results" section below if unit tests are not applicable to this PR. -->
## Test Results
| Target / Platform | Delphi Version | OpenSSL Version | Result |
| :--- | :--- | :--- | :--- |
| Win32 / Win64 | Delphi 13 / ... | 4.x / 3.x | Pass / Fail / N/A |
| Linux64 / macOS64 | Delphi 13 / ... | 4.x / 3.x | Pass / Fail / N/A |

## Checklist
- [ ] **No manual edits to generated files:** `Packages/`, `Source/TaurusTLS_Vers.inc`, `version.txt`, and `TaurusTLS_Developers.TaurusTLS.dspec` were not modified manually or by the IDE. *(If you added/removed source units, regenerate them using the workflow or `versionmanager` below.)*
- [ ] **Local IDE settings excluded:** Any machine-specific paths or compiler options are kept outside tracked project files (see [CONTRIBUTING.md](../CONTRIBUTING.md) for RAD Studio Option Sets and Lazarus overrides).
- [ ] **Build & tests:** Relevant Delphi/Lazarus targets compile and unit tests pass *(or note why not applicable)*.
- [ ] **Clean commits:** Commits are focused on this change and include no unrelated or temporary files.

> [!IMPORTANT]
> **Auto-generated project & version files**
> The **Check Generated Files** workflow automatically verifies that `Packages/`, `Source/TaurusTLS_Vers.inc`, `version.txt`, and `TaurusTLS_Developers.TaurusTLS.dspec` match canonical output and contain no unexpected files.
>
> If you added or removed units under `Source/`, regenerate these files using one of the following (in order of preference):
> 1. **GitHub Actions (recommended):** Run **Actions → Sync Generated Files** on your branch (or fork).
> 2. **Helper scripts:** Run `.\Scripts\regenerate-packages.ps1` (PowerShell) or `.\Scripts\regenerate-packages.cmd` (Windows CMD) from the **repository root** — automatically downloads and SHA-256-verifies the pinned `versionmanager` release.
> 3. **Direct CLI (last option):** [`versionmanager`](https://github.com/TaurusTLS-Developers/versionmanager) is an open-source tool — use a [precompiled binary](https://github.com/TaurusTLS-Developers/versionmanager/releases) or compile it from source, then run from the **repository root**:
>    ```text
>    versionmanager generate -w . -c config/versionmanager.ini
>    ```
