# Maintaining TaurusTLS

This guide documents repository automation, required GitHub settings, branch protection policies, and release procedures for members of [`TaurusTLS-Maintainers`](#4-teams-permissions-and-codeowners). It intentionally records only configuration **names** and policies — never secret values, internal IDs, or private credentials.

For general contributor guidelines, see [CONTRIBUTING.md](CONTRIBUTING.md).

## 1. GitHub Actions Workflows

| Workflow | File | Trigger | Permissions | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **Check Generated Files** | `.github/workflows/check-generated.yml` | `pull_request` (path-filtered), `workflow_dispatch` | `contents: read` | Read-only check verifying no unexpected files exist under `Packages/` and that generated project/version files match canonical output. Safe for external forks. |
| **Sync Generated Files** | `.github/workflows/sync-generated.yml` | `workflow_dispatch` | `contents: write` | Regenerates managed files on non-`main` branches and pushes a commit. Fails immediately if run on `main`. |
| **Draft Release** | `.github/workflows/draft-release.yml` | `workflow_dispatch` | `contents: write`, `pull-requests: write` | Prepares release bumps/PRs on `releases/*` and creates Draft Releases on `main` or `beta/*`. Gated by the `release` environment. |
| **TaurusTLS GitHub Notifications** | `.github/workflows/Notifications.yml` | `push` (test branch), `pull_request_target`, `issues`, `issue_comment` | `checks: read`, `statuses: read`, `pull-requests: read` | Sends Telegram alerts for issues, comments, and PR events. For open PR events, waits until PR checks pass without merge conflicts before sending. |

All workflows that invoke [`versionmanager`](https://github.com/TaurusTLS-Developers/versionmanager) share the composite action `.github/actions/setup-versionmanager/action.yml`, which loads the pinned release configuration from `config/versionmanager-tool.env`, caches the Linux binary, and verifies its SHA-256 checksum.

> **Security note:** `TaurusTLS GitHub Notifications` uses `pull_request_target` with read-only `GITHUB_TOKEN` permissions, **never** checks out or executes PR branch code, and reads event metadata from `GITHUB_EVENT_PATH` without shell interpolation. Note that it still has access to the Telegram notification secrets listed in Section 3.

## 2. Managing the Pinned `versionmanager` Release

The single trusted source of truth for [`versionmanager`](https://github.com/TaurusTLS-Developers/versionmanager) (an open-source tool usable via precompiled releases or built from source) is:

- `config/versionmanager-tool.env` — protected by `.github/CODEOWNERS`; only Code Owners (members of [`TaurusTLS-Maintainers`](#4-teams-permissions-and-codeowners)) can approve changes to this file.

Both `.github/actions/setup-versionmanager/action.yml` and `Scripts/regenerate-packages.{ps1,cmd}` read this file to verify the binary's SHA-256 checksum against the pinned release hash before executing it. Checksum pinning verifies integrity against the recorded hash, so maintainers should still confirm the authenticity of the upstream release before updating `config/versionmanager-tool.env`.

### How to Upgrade `versionmanager`

1. Publish or verify the target release in `TaurusTLS-Developers/versionmanager` and inspect its `SHA256SUMS.txt`.
2. Update the pinned values in `config/versionmanager-tool.env`:
   - `VM_VERSION` (release tag)
   - `VM_SHA256_LINUX` (SHA-256 of the `versionmanager` Linux64 asset)
   - `VM_SHA256_WINDOWS` (SHA-256 of the `versionmanager.exe` Windows asset)
3. Verify locally from the repository root:
   ```text
   .\Scripts\regenerate-packages.ps1 -Action validate
   ```
4. Open a pull request to `main` and confirm **Check Generated Files** passes with the updated version.

## 3. GitHub Environments, Secrets, and Variables

### `release` Environment

Configure under **Settings → Environments → `release`**:

- **Required reviewers:** [`TaurusTLS-Maintainers`](#4-teams-permissions-and-codeowners) team (ensures a maintainer approves every release workflow run; enable **Prevent self-review** where supported).
- **Deployment branches and tags:** Selected branches only (keep these patterns strictly aligned with the release branch ruleset so no unprotected branch can access release secrets):
  - `main`
  - `releases/*`
  - `beta/*`

### Required Secrets and Variables

Only configuration **names** are listed below. Never commit or paste secret values into issues, pull requests, logs, or documentation.

| Name | Type | Scope | Used By | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `RELEASE_BOT_CLIENT_ID` | Secret | `release` environment | `draft-release.yml` (automated release flow) | Client ID of the organization GitHub App used to mint short-lived tokens for automated release bumps and PRs. |
| `RELEASE_BOT_PRIVATE_KEY` | Secret | `release` environment | `draft-release.yml` (automated release flow) | PEM private key for the organization GitHub App. |
| `TLG_BOT_TKN_TAURUSTLSDEV_BOT` | Secret | Repository | `Notifications.yml` | Telegram Bot API token used to send notifications. |
| `TLG_CHAT_ID_TAURUSTLS_ALERTS` | Secret | Repository | `Notifications.yml` | Destination Telegram chat ID. |
| `TLG_THRD_ID_TAURUSTLS_ALERTS` | Variable | Repository | `Notifications.yml` | Optional Telegram forum topic/thread ID. |

> Manual local release preparation (bumping and regenerating locally with `Scripts/regenerate-packages.{ps1,cmd}` or `versionmanager`, pushing, and then running a draft-only workflow) uses only the built-in `GITHUB_TOKEN` and does not require the GitHub App secrets.

### Organization GitHub App Guidelines

When configuring or rotating the GitHub App used for automated release preparation:

- **Permissions (least privilege):** Grant only `Contents: Read and write` and `Pull requests: Read and write`.
- **Installation scope:** Install the App **only** on the `TaurusTLS` repository (not organization-wide).
- **Key rotation:** Generate a new PEM private key in the App settings, update `RELEASE_BOT_PRIVATE_KEY` in the `release` environment, verify with a `dry_run: true` workflow run, and then delete the old key.

## 4. Teams, Permissions, and `CODEOWNERS`

| Team | Repository Role | Visibility | Approval Scope (`.github/CODEOWNERS`) |
| :--- | :--- | :--- | :--- |
| `TaurusTLS-Reviewers` | `Write` | Visible | `/Source/`, `/Tests/`, `/Doc/` |
| `TaurusTLS-Maintainers` | `Maintain` | Visible | Default (`*`), `/.github/`, and all paths outside the reviewer scope (including `config/`, `templates/`, `Packages/`, `version.ini`, `MAINTAINING.md`, and `CODEOWNERS` itself). |

Key notes:

- `Admin` is **not** interchangeable with `Maintain` — reserve `Admin` strictly for repository/organization administration (settings, environments, secrets, and rulesets).
- A team needs at least `Write` permission for its approvals to satisfy required/Code Owner reviews. Branch rulesets still prevent direct pushes to protected branches.
- Teams must be **Visible** (not *Secret*) so GitHub can resolve them in `.github/CODEOWNERS`.
- GitHub evaluates `.github/CODEOWNERS` from the **pull request's target branch**, so a PR cannot alter `CODEOWNERS` and self-approve the change. Requiring Code Owner review does not prevent other `Write`-access reviewers from approving, but merge remains blocked until a required Code Owner approves.

## 5. Branch Rulesets

### Default Branch (`main`)

- **Conditions:** `~DEFAULT_BRANCH`
- **Rules:**
  - Block branch creation, deletion, and non-fast-forward (force) pushes.
  - Require pull request before merging:
    - Allowed merge method: **Merge**
    - Required approving reviews: **1**
    - **Require review from Code Owners** (enforces `.github/CODEOWNERS`)
    - Dismiss stale approvals when new commits are pushed
    - Require conversation resolution before merging
    - Require extra approval for unattributed changes
  - Restrict direct updates to authorized maintainers.

### Release Branches (`releases/*` and `beta/*`)

- **Conditions:** `releases/*`, `beta/*` (if nested sub-paths such as `releases/**/*` are used, ensure they match the `release` environment deployment branch rules and workflow policy).
- **Rules:**
  - Block deletion and non-fast-forward (force) pushes.
  - Require pull request before merging.
  - Restrict branch creation and updates to authorized maintainers and, for automated release bumps, the dedicated least-privilege organization GitHub App.

### Additional Recommendations

- **Required status checks:** Avoid marking path-filtered workflows (such as `Check Generated Files`) as required status checks unless path filtering is removed or a fallback status check is configured, otherwise unrelated PRs can remain stuck waiting.
- **Release tag protection:** Consider protecting `v*` release tags against deletion or overwriting so published release tags remain immutable.

## 6. Release Procedure

### Stable Release (`main`)

1. Create a release branch `releases/v<Major>.<Minor>.<Release>.<Build>` from the latest `main`.
2. Run **Actions → Draft Release** on that branch with the desired increment action and **`dry_run: true`** first to verify token access, configuration, version bumping, and generated files without modifying the repository.
3. Run the release bump:
   - **Automated (GitHub Actions):** Re-run **Draft Release** on `releases/...` with **`dry_run: false`**. It bumps `version.ini`, regenerates managed files, commits, pushes, and opens/updates a PR to `main`.
   - **Manual local generation (`versionmanager`):** Run `.\Scripts\regenerate-packages.ps1 -Action bump` (or `.cmd`; add `-Minor` or `-Major` if needed) from the repository root, commit, push, and open a PR to `main`.
4. Confirm **Check Generated Files** passes and merge the PR into `main`.
5. Run **Actions → Draft Release** on `main` with **Create draft release (keep current version)** (`dry_run: false`).
6. Review the generated Draft Release notes on GitHub and publish the release.

### Beta Pre-Release (`beta/*`)

1. Create or update a `beta/<name>` branch.
2. Run **Actions → Draft Release** on `beta/<name>` (either bumping automatically via the workflow or keeping the current version after local generation with `versionmanager`).
3. Review the created Draft Pre-release (`v<Major>.<Minor>.<Release>-beta.<Build>`) and publish when ready.

## 7. Security Checklist for Workflow Changes

Before approving changes under `.github/` or `config/`:

- Never check out or execute untrusted PR head code inside a `pull_request_target` workflow.
- Keep pull-request check workflows strictly read-only (`contents: read`) so they remain safe for external forks.
- Keep release credentials scoped to the reviewer-gated `release` environment.
- Pin external executable downloads by SHA-256 in `config/versionmanager-tool.env`.
- Never interpolate untrusted event data (PR titles, branch names, comments, or filenames) directly into shell scripts; read from `GITHUB_EVENT_PATH` or pass values through `env:`.
- Sanitize untrusted PR metadata, branch names, and filenames (and use 4-space indented code blocks) before writing them to `GITHUB_STEP_SUMMARY`.
- Use explicit least-privilege `permissions:` blocks on every workflow and GitHub App token request.
- Store sensitive workflow data (tokens, private keys, and private IDs) in Repository or Environment Secrets to reduce exposure risk.
- Consider pinning third-party GitHub Actions to full commit SHAs and verifying cached tool binaries against their pinned checksums before execution.
