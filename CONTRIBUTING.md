# Contributing to secret

This guide covers setting up a local development environment on Windows or macOS, building and testing the project, and submitting a pull request. For architecture details and AI agent guidance see [AGENTS.md](AGENTS.md).

## Coverage baseline

CI fails if unit-test statement coverage drops below `.github/coverage-baseline.json`, which holds two figures per OS: `repo` (all packages) and `docker_helper` (`cmd/dockercredential.go` and `cmd/docker-credential-secret`). Check your platform with:

```sh
python3 -I scripts/coverage-gate.py
```

The baselines only go up. When your change raises coverage, run the same command with `--update` and commit the file; it refuses to lower a value. For the other platforms, copy the measured figures from the coverage table in that CI job's summary.

## Prerequisites — macOS

Install the following tools via [Homebrew](https://brew.sh):

```sh
brew install go               # Go 1.26+ (CI uses 1.26; any later release works)
brew install gh               # GitHub CLI — used for cloning and creating PRs
brew install goreleaser       # for release dry-runs
```

`git` ships with Xcode Command Line Tools. If not already installed, run:

```sh
xcode-select --install
```

After installation, verify the tools are on your `PATH`:

```sh
go version && git --version && gh --version && goreleaser --version
```

The default `Keychain` backend calls the built-in `/usr/bin/security` CLI via `os/exec` and needs no C toolchain at runtime, but the opt-in `PasswordsApp` backend (`--passwords-app`) is compiled into every macOS build via cgo (`backend/passwords_app.go`, `#cgo LDFLAGS: -framework Security -framework CoreFoundation`) — so a plain `go build .` still needs `CGO_ENABLED=1` (the default) and the Xcode Command Line Tools installed above; `CGO_ENABLED=0 go build .` fails to compile.

## Prerequisites — Windows

Install the following tools via [winget](https://learn.microsoft.com/windows/package-manager/winget/):

```powershell
winget install --id GoLang.Go -e          # Go 1.26+ (CI uses 1.26; any later release works)
winget install --id Git.Git -e
winget install --id GitHub.cli -e         # gh — used for cloning and creating PRs
winget install --id goreleaser.goreleaser -e  # goreleaser — for release dry-runs
```

Restart your terminal after installation so that `go`, `git`, `gh`, and `goreleaser` are on your `PATH`.

**Already have an older Go?** Upgrade it with `winget upgrade --id GoLang.Go -e` from an **elevated** (Administrator) terminal; a non-elevated one fails with `0x80070005 Access is denied`. With `GOTOOLCHAIN=auto` (the default) `go build` and `go test` fetch the 1.26 toolchain named in `go.mod` on their own, but `scripts/coverage-gate.py` then fails with `version "go1.26.0" does not match go tool version "go1.25.x"` until the installed Go is 1.26 or later. Check with `go version`.

To run `scripts/docker-credential-integration.py` without `--skip-docker`, also install Docker Desktop and start it so the daemon is running:

```powershell
winget install -e --id Docker.DockerDesktop --custom "--accept-license --backend=wsl-2"   # elevated terminal
```

No C compiler or CGO toolchain is required — the Windows backend calls `Advapi32.dll` via Go syscalls (`CGO_ENABLED=0`).

## Clone the repository

```sh
gh repo clone asnowfix/secret
cd secret
```

Or with plain git:

```sh
git clone https://github.com/asnowfix/secret.git
cd secret
```

## Build & run

```sh
go build .        # produces ./secret (or secret.exe on Windows)
go install .      # installs to $GOPATH/bin
go run . <cmd>    # run directly without installing
```

Build with version injection (matches what a tagged release reports):

```sh
go build -ldflags "-X github.com/asnowfix/secret/cmd.version=$(git describe --tags --always --dirty)" .
./secret version
```

Cross-compile sanity check — all three platforms must build cleanly because the CI matrix covers Linux, macOS, and Windows:

```sh
GOOS=darwin go build ./...
GOOS=linux go build ./...
GOOS=windows go build ./...
```

## Local CI parity

Run the same three commands that `.github/workflows/ci.yml` runs on every PR before pushing:

```sh
go build ./...
go vet ./...
go test ./...
```

`go test ./...` runs the real unit test suite for `cmd/` and `backend/` (~9s). Adding tests alongside your change is expected for new logic, not just welcome.

## Manual smoke test (Windows)

```sh
secret set my-service my-account my-password
secret login my-service        # should print: my-account
secret password my-service     # should print: my-password
secret edit                    # opens Windows Credential Manager UI
secret delete my-service
secret version
```

To check `git-credential-secret` against the real Credential Manager and alongside Git Credential Manager (bundled with Git for Windows), run:

```powershell
python3 -I scripts/git-credential-windows-integration.py
```

It uses a throwaway `secret-itest-<random>.invalid` host, ignores your git configuration, and removes what it created. The GCM checks are skipped if GCM is not installed. The Docker equivalent is `scripts/docker-credential-integration.py` (needs Docker Desktop for the full run).

## WSL2 test

`scripts/wsl-integration.py` checks the WSL trampoline for `secret` and both credential helpers against the real Credential Manager. Run it with Windows Python from a checkout on a Windows drive (Windows Go cannot build from `\\wsl.localhost`):

```powershell
python -I scripts/wsl-integration.py            # uses the default WSL2 distribution
```

CI runs it on `windows-2025` (`.github/workflows/wsl2.yml`) for every PR and again before a release.

## Manual smoke test (macOS)

```sh
secret set my-service my-account my-password
secret login my-service        # should print: my-account
secret password my-service     # should print: my-password
secret edit                    # opens Keychain Access.app
secret delete my-service
secret version
```

The macOS backend stores entries in the login keychain via `/usr/bin/security`. You can inspect them in **Keychain Access.app** (opened by `secret edit`) under the login keychain to confirm the entry was created and removed correctly.

## Publishing a release

Releases are fully automated via `.github/workflows/release.yml`. Pushing a version tag runs the WSL2 test and, if it passes, goreleaser, which:

1. Builds binaries for Linux, macOS, and Windows.
2. Creates a GitHub Release and uploads the archives.
3. Commits a Scoop manifest to [`asnowfix/scoop-secret`](https://github.com/asnowfix/scoop-secret).
4. Opens a PR against [`microsoft/winget-pkgs`](https://github.com/microsoft/winget-pkgs) via the [`asnowfix/winget-pkgs`](https://github.com/asnowfix/winget-pkgs) fork.

Steps 3 and 4 write to repositories outside `asnowfix/secret`, so `GITHUB_TOKEN` (which is scoped to the current repo) is not sufficient. The workflow uses a `GH_PAT` secret instead.

### Setting up GH_PAT

goreleaser needs a token with **Contents: Read & Write** and **Pull requests: Read & Write** access to both `asnowfix/scoop-secret` and `asnowfix/winget-pkgs`.

**Fine-grained PAT — current limitation:** GitHub's fine-grained PAT UI does not currently allow selecting forked repositories (such as `winget-pkgs`) as individual resource targets. Until that restriction is lifted, use a **classic PAT** instead:

1. Go to **github.com/settings/tokens** → **Generate new token (classic)**.
2. Select the `repo` scope (full repository access).
3. Set an expiry appropriate for your release cadence.
4. Copy the generated token.
5. Store the token as a repository secret using the GitHub CLI:
   ```sh
   gh secret set GH_PAT --repo asnowfix/secret
   ```
   `gh` will prompt you to paste the value (input is hidden and never stored in shell history).

Once GitHub lifts the fine-grained PAT restriction on forks, you can replace the classic token with a fine-grained one scoped only to `asnowfix/scoop-secret` and `asnowfix/winget-pkgs`.

### Triggering a release

```sh
git tag v1.2.3
git push origin v1.2.3
```

The CI job runs goreleaser and handles everything else. The winget PR is reviewed and merged by Microsoft's automated validation pipeline (typically within a few hours).

## Release dry-run (optional)

Before tagging a release, verify that the GoReleaser pipeline still works:

```sh
goreleaser check                                       # validate .goreleaser.yaml
goreleaser release --snapshot --clean --skip=publish   # build all artefacts without publishing
# inspect ./dist/ for archives and checksums.txt
```

## Creating a pull request

1. Create a branch from `main`:
   ```sh
   git checkout -b <topic>
   ```
   Branch names in this repo are short and descriptive: `worktree-cmd-version`, `windows-credential-manager`.

2. Commit your changes. **Policy from [AGENTS.md](AGENTS.md):**
   - Do NOT include `Co-Authored-By` trailers.
   - Do NOT include "Generated with Claude Code" strings.

3. Open a PR with the GitHub CLI:
   ```sh
   gh pr create --fill
   ```
   `--fill` pre-populates the PR body from `.github/PULL_REQUEST_TEMPLATE.md`. Fill in all sections before submitting.

4. Wait for `ci-gate` to pass before requesting review. It requires the Windows and Linux builds and the WSL2 test, and fails if the macOS job fails. A macOS job that is cancelled (no runner, or over its time limit) is ignored, so check that it ran when your change touches macOS code.
