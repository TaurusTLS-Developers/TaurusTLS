## Summary
<!-- Briefly describe what changed and why. -->

## Checklist
- [ ] No manual or IDE-generated edits to managed files (`Packages/**/*.{dproj,dpk,groupproj,lpk}`, `Source/TaurusTLS_Vers.inc`, `version.txt`, `TaurusTLS_Developers.TaurusTLS.dspec`)
- [ ] Any local IDE paths/options are kept outside tracked `.dproj` files (e.g. `Packages/local.optset`)
- [ ] Relevant tests build and pass (if applicable)

> **Note:** Project and version files under `Packages/` are generated automatically by `versionmanager`.
> If this PR modifies them, the automated `pr-guard` check will fail with instructions to revert them (intentional updates can be merged by a maintainer using branch-protection bypass).
