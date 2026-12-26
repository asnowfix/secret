# AGENTS.md

This file provides guidance to AI coding agents working with code in this repository.

## Build & Run

```sh
go build .          # produces ./secret
go install .        # installs to $GOPATH/bin
go run . <command>  # run without installing
```

Run the test suite:
```sh
go test ./...       # unit tests for cmd/ and backend/, ~9s
```

Cross-compile check:
```sh
GOOS=linux go build ./...
GOOS=windows go build ./...
```

## Architecture

This is a Cobra+Viper CLI (`main.go` → `cmd/` → `backend/`) that abstracts platform-native secret stores behind a single `backend.Backend` interface.

**Key design decisions:**

- **Backend availability is compile-time, selection is also runtime-overridable**: `cmd/backend_darwin.go`, `cmd/backend_linux.go`, `cmd/backend_windows.go` each provide `selectBackend() (backend.Backend, error)` gated by `//go:build` tags — which backends exist in a given binary is still fixed at compile time, and new backends for a specific OS still go in a file with the matching build tag. Within a build, `selectBackend()` reads the `SECRET_BACKEND` env var (via `backendEnvValue()` in `cmd/backend_common.go`, which wraps `viper.GetString("backend")` and trims surrounding whitespace but does not case-fold; `cmd/root.go`'s `init()` sets `SetEnvPrefix("SECRET")` + `AutomaticEnv()`) to pick among the backends available on that platform, defaulting to the platform default when unset and erroring on a value this platform does not recognise (see issue #7 and `cmd/backend_common.go`'s `errUnrecognisedBackend`). On macOS, `--passwords-app` still wins over `SECRET_BACKEND` when both are given.
- **The macOS Keychain backend shells out to `/usr/bin/security`** rather than using cgo. This preserves ACL behavior (the `-T /usr/bin/security` flag grants non-interactive access).
- **Backend interface** (`backend/backend.go`): all backends implement `IsAvailable`, `GetUsername`, `GetPassword`, `Add`, `Delete`, `Edit`, `List`. Return `*ErrNotFound` or `*ErrUnavailable` for typed error handling; `Delete` returns `*ErrAmbiguous` (deleting nothing) on backends whose `Delete` removes every matching item (Secret Service, Passwords.app) when more than one matches (the macOS Keychain backend does not refuse and removes the first match only: #49, #43); `List` may additionally return `*ErrNotSupported` for backends that cannot enumerate at all.
- **Runtime availability check**: `PersistentPreRunE` in the root command calls `b.IsAvailable()` before any subcommand runs (guards against locked keychains, missing daemons, etc.).

## Adding a New Backend

1. Create `backend/<name>.go` (with appropriate `//go:build` tag if platform-specific).
2. Implement `backend.Backend`.
3. Wire it into the appropriate `cmd/backend_<os>.go` file's name-to-backend switch (`resolveBackendName` on darwin, `selectBackend()` directly on linux/windows, which have no flag-validation path to share it with), giving it a `SECRET_BACKEND` name (add it to that file's `<os>BackendNames` slice and to `knownBackendNames` in `cmd/backend_common.go` so unrecognised-value errors on other platforms can name it correctly). The `<os>BackendNames` slice is checked against that switch's own cases by that platform's `TestSelectBackend_<OS>_AllOwnNamesAccepted` test (`cmd/backend_<os>_test.go`) — both live in the same build, so if you add a name to one and forget the other, that test fails. On darwin, `TestSelectBackend_Darwin_FlagPathSilentForAllOwnNames` covers the `--passwords-app` validation path too, because it shares `resolveBackendName` with the normal path rather than carrying its own copy of the name list — do not reintroduce a second switch or list there. `knownBackendNames` cannot be checked this way: the build-tag architecture means no single build can see another platform's switch, so keeping that one in sync across platforms is still on you (see its doc comment in `cmd/backend_common.go`).

## Running CI steps locally

Mirrors what the `ci.yml` workflow runs on every PR:

```sh
go build ./...
go vet ./...
go test ./...
python3 -I scripts/coverage-gate.py   # no-decrease coverage gate, see CONTRIBUTING.md
```

Build with version injection (matches what a release binary reports):

```sh
go build -ldflags "-X github.com/asnowfix/secret/cmd.version=$(git describe --tags --always --dirty)" .
./secret version
```

Dry-run the release pipeline locally (requires `goreleaser` in PATH):

```sh
goreleaser check                                  # validate .goreleaser.yaml
goreleaser release --snapshot --clean --skip=publish  # build all release artefacts without publishing
# inspect ./dist/ for archives + checksums.txt
```

## Live testing on Linux (GNOME keyring)

On a non-headless Linux box with a live gnome-keyring (the dev host `palmbeach` is one) on the session bus (`org.freedesktop.secrets`, collection `login`), the Secret Service backend can be tested for real instead of mock-only:

```sh
SECRET_LIVE_DBUS_TEST=1 go test ./backend/... -run TestSecretServiceLive -v -count=1
```

The git helper check (store/fill/reject through `git credential`) works against it too; use a unique `.invalid` host.

Locked-keyring check: lock the collection, then run `secret password <svc>`:

```sh
busctl --user call org.freedesktop.secrets /org/freedesktop/secrets org.freedesktop.Secret.Service Lock ao 1 /org/freedesktop/secrets/collection/login
```

The user must answer or cancel the GNOME dialog; an agent cannot. Locking is reversible here (unlike macOS, #62). Verified 2026-10-28: unlock answered gives the password; Cancel gives `prompt was dismissed` (exit 1); delete while locked gives `IsLocked` with no prompt.

Not yet verified: `set` over an existing item while locked and cancelled, and `list` while locked.

## Packaging

Distribution through package managers is planned in #99. Research and decisions live in `docs/packaging/`; the files that get submitted live in `packaging/` (`packaging/homebrew/` for the Homebrew formula, with its Linux validation commands in its README). The formula builds from the tag's source tarball, so never move or re-create a published tag. Release artefacts still come from `.goreleaser.yaml`; do not change it for packaging work without an issue.

## Handover

The handover issue is #77: keep its body and step log current at every important turn.

## Commits and PRs

Do NOT include `Co-Authored-By` trailers or `Generated with Claude Code` strings in commit messages or PR descriptions.
