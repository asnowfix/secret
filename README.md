# secret

A unified CLI that delegates to the platform's native secret store. One command, any desktop.

## Objective

Provide a single `secret` binary that works identically across macOS, Linux, and Windows by abstracting over each platform's built-in credential manager. Scripts, shell profiles, and automation tools call `secret` without caring which backend is active.

## Architecture

```
┌───────────────────────────────────────────────────────┐
│                      CLI (Cobra)                      │
│  secret login|password|add|delete|edit|list <service> │
└───────────────────────────┬───────────────────────────┘
                            │
                            ▼
┌─────────────────────────────────────────────────┐
│              backend.Backend interface           │
│  IsAvailable · GetUsername · GetPassword         │
│  Add · Delete · Edit · List                     │
└────┬──────────┬──────────┬──────────┬───────────┘
     │          │          │          │
     ▼          ▼          ▼          ▼
Keychain     Passwords.app  Win Cred  libsecret
(macOS,      (macOS 15+,    (Windows)  (Linux,
default)     opt-in)                   planned)
```

Which backends are *available at all* is compile-time, via Go build tags (`darwin`, `linux`, `windows`) — a Linux binary has no Keychain code in it, for instance. Which one is *used* can be overridden at runtime with the `SECRET_BACKEND` environment variable; see [Backend selection](#backend-selection) below. On macOS, absent an override, `selectBackend()` returns `Keychain` by default; pass `--passwords-app` to opt into the legacy `PasswordsApp` backend instead (not recommended — see the "macOS — Passwords.app" section below). `-k` / `--keychain` is still accepted for backward compatibility but is a no-op now that `Keychain` is the default.

## Backend selection

Set `SECRET_BACKEND` to override the platform default at runtime, for the `secret` CLI, `git-credential-secret` and `docker-credential-secret`:

```sh
SECRET_BACKEND=passwords-app secret login my-service   # macOS: opt into the legacy Passwords.app backend
SECRET_BACKEND=keychain secret login my-service         # macOS: Keychain, explicitly (same as the default)
SECRET_BACKEND=credential-manager secret login my-service  # Windows: the only backend, spelled out explicitly
SECRET_BACKEND=secret-service secret login my-service   # Linux (non-WSL): the only backend, spelled out explicitly
```

The accepted values are per-platform, because the backends themselves are behind Go build tags — `SECRET_BACKEND=secret-service` on macOS is rejected, not silently ignored, and the error says the name is valid on Linux rather than treating it as a plain typo. Any value this platform does not recognise at all is a hard error naming the accepted values, never a silent fall-back to the default.

On macOS, `--passwords-app` takes precedence over `SECRET_BACKEND` when both are given: it is a deliberate, per-invocation flag, whereas the environment variable is typically inherited from a shell profile or CI environment set once for a whole session. When the flag is given, `SECRET_BACKEND` does not affect the outcome — an unrelated value it happens to hold cannot break the invocation. It is, however, still checked: a value that would otherwise be a hard error here is reported as a warning on stderr, so a broken `SECRET_BACKEND` inherited alongside a `--passwords-app` alias doesn't go unnoticed until `git-credential-secret` — which cannot take the flag at all — hits the same value cold and reports it as a hard error instead.

Under WSL, `SECRET_BACKEND` is **not** consulted before the trampoline: the WSL-to-Windows re-exec (see [WSL](#wsl-windows-subsystem-for-linux) below) always runs first and unconditionally, so it is the Windows binary that reads the variable. WSL does not forward environment variables to Windows programs by default: to pass `SECRET_BACKEND` from the WSL side to `secret.exe`/`git-credential-secret.exe`, also list it in `WSLENV` (`export WSLENV="${WSLENV:+$WSLENV:}SECRET_BACKEND"`).

`git-credential-secret` honours `SECRET_BACKEND` too, even though `--passwords-app` is unreachable from it (it never builds the Cobra command tree — see its own doc comment). Both binaries select a backend through the same shared function, so this keeps them from silently disagreeing about which store is authoritative when the variable is set.

## Installation

### macOS

```sh
go install github.com/asnowfix/secret@latest
```

Or download the `darwin` archive from the [releases page](https://github.com/asnowfix/secret/releases) and place the binary on your `PATH`.

### Windows

```powershell
winget install asnowfix.secret
```

Or via [Scoop](https://scoop.sh):

```powershell
scoop bucket add asnowfix https://github.com/asnowfix/scoop-secret
scoop install secret
```

### WSL (Windows Subsystem for Linux)

The Linux `secret` binary auto-detects WSL and trampolines every command to `secret.exe` on the Windows host. The same applies to `git-credential-secret` (see [Git credential helper](#git-credential-helper) below): a WSL-built `git-credential-secret`, invoked by `git` under that exact name, trampolines to `git-credential-secret.exe` on the Windows host — not to `secret.exe`, which has no matching subcommand. Which Windows-side binary a given WSL binary trampolines to is derived from its own name, so this falls out of installing both `secret.exe` and `git-credential-secret.exe` on the Windows host the same way (they ship together in every release archive, Scoop package, and winget install). Two steps are required:

**1. Install `secret.exe` (and `git-credential-secret.exe`, if you use the git credential helper) on the Windows host** (from a PowerShell or cmd prompt, not inside WSL):

```powershell
winget install asnowfix.secret
# or: scoop bucket add asnowfix https://github.com/asnowfix/scoop-secret && scoop install secret
```

**2. Install the Linux `secret` binary inside WSL:**

If Go is not already installed:

```sh
sudo snap install go --classic
```

Then install `secret`:

```sh
go install github.com/asnowfix/secret@latest
```

Or download the `linux` archive from the [releases page](https://github.com/asnowfix/secret/releases) and place the binary on your `PATH`.

After that, `secret` (and `git-credential-secret`, if built alongside it — e.g. via `go install github.com/asnowfix/secret/cmd/git-credential-secret@latest`) works transparently from your WSL shell — credentials are stored in the Windows Credential Manager on the host.

If the Windows-side counterpart binary (`secret.exe` or `git-credential-secret.exe`, matching whichever one you ran) is not found on the Windows `PATH`, the WSL binary will print an error with installation instructions.

#### Scoop installed after WSL was already running

WSL takes a snapshot of the Windows `PATH` at launch. If you installed Scoop (or `secret`) after your WSL session was already open, WSL won't see Scoop's shims directory yet and `secret.exe` will appear missing.

First, make sure Scoop's shims directory is in your **permanent** Windows user `PATH` (from PowerShell):

```powershell
# Check — should print a line containing "scoop\shims"
[Environment]::GetEnvironmentVariable("Path", "User") -split ";" | Select-String "scoop"

# If missing, add it:
$old = [Environment]::GetEnvironmentVariable("Path", "User")
[Environment]::SetEnvironmentVariable("Path", "$old;$env:USERPROFILE\scoop\shims", "User")
```

Then restart WSL so it picks up the updated `PATH`:

```powershell
wsl --shutdown
```

Reopen your WSL terminal and verify:

```sh
which secret.exe
```

## Usage

```sh
secret login <service>          # retrieve account/username
secret password <service>       # retrieve password
secret set <service> [account] <password>  # store credential (asks before overwriting; -y skips)
secret delete <service>         # remove credential
secret edit                     # open native UI
secret list                     # list service names of all secrets in the backend
```

Aliases: `username` and `client_id` map to `login`; `client_secret` maps to `password`.

## Git credential helper

`secret` also ships a second binary, `git-credential-secret`, that implements git's [credential-helper protocol](https://git-scm.com/docs/gitcredentials) on top of the same platform-native secret store. Once it's on your `PATH` (it's bundled alongside `secret` in every release archive, Scoop package, and `go install` of this module), enable it with:

```sh
git config --global credential.helper secret
```

From then on, `git clone`/`git push`/etc. against an HTTPS remote will transparently use a credential already in your OS secret store instead of prompting, and will offer to store one you type interactively so you're not asked again.

A credential stored this way is discoverable — and vice versa — by the plain `secret` CLI: `git` authenticating against `https://github.com/owner/repo.git` looks up (and `secret set`/`secret login`/`secret password` read back) the service `github.com`. That interop is intentional: a credential you stored by hand with `secret set github.com <user> <token>` is picked up by git with no extra configuration, and one git stores interactively (or via `git credential approve`) is readable with `secret login github.com` / `secret password github.com`. If you turn on [`credential.useHttpPath`](https://git-scm.com/docs/gitcredentials#Documentation/gitcredentials.txt-useHttpPath) for a host, the repository path is folded into the service key too (e.g. `github.com/owner/repo.git`), so different repositories under the same host can have distinct stored credentials — git only sends a path in the first place when that option is set, so plain host-only lookups are unaffected either way.

When git sends a username (the remote URL is `https://alice@github.com/...`, `credential.<url>.username` is set, or on every `store` and `erase` after a login), the helper keys the credential on `user@host` (`alice@github.com`, plus `/path` when git sends one) so two accounts on one host coexist. `get` with a username tries `alice@github.com` first, then the bare `github.com` entry only if its stored username is `alice`; `get` with no username reads the bare `github.com` entry first; if there is none and exactly one `user@host` entry exists for the host, that entry is returned, and with zero or several git prompts (the helper never guesses among several). `store` with a username writes `alice@github.com` and also refreshes the bare `github.com` password if that entry exists and belongs to `alice` (it never creates or changes a bare entry for another user). `erase` with a username deletes `alice@github.com` and also the bare `github.com` entry when its stored username is `alice` (a bare entry for another or unreadable username is never touched). `secret list` shows these entries as plain `user@host`, and `secret delete alice@github.com` removes one. Known limitation: a username containing `@` or `/` can make keys ambiguous (for example `a@b.org@github.com` could be read as user `a@b.org` on `github.com` or as another split); the helper confirms a username-less match against the stored username, but such names are not otherwise disambiguated.

`git config credential.helper secret` works because `git` resolves a bare `credential.helper` value to an executable named `git-credential-<value>` on `PATH` (see `gitcredentials(7)`) — there is no configuration form where git invokes `secret <subcommand>` as a single helper, so this project ships `git-credential-secret` as its own build target rather than a `secret` subcommand.

Only `username`/`password` round-trip through the OS secret store; other credential attributes git's protocol supports (`authtype`, `oauth_refresh_token`, `password_expiry_utc`, ...) are not persisted, since `backend.Backend` has no fields for them.

Under WSL, a WSL-built `git-credential-secret` trampolines to `git-credential-secret.exe` on the Windows host, the same way `secret` trampolines to `secret.exe` — see [WSL](#wsl-windows-subsystem-for-linux) above.

## Docker credential helper

A third binary, `docker-credential-secret`, implements Docker's [credential-helper protocol](https://docs.docker.com/go/credential-store/) so that `docker login` stores registry credentials in your OS secret store rather than base64-encoded in `config.json`.

### Setup

1. Put `docker-credential-secret` on your `PATH`. It ships in the same release archives as `secret`; from source, run `go install github.com/asnowfix/secret/cmd/docker-credential-secret@latest`. On Windows the file is `docker-credential-secret.exe`.
2. In `~/.docker/config.json`, set `credsStore` (replacing any existing value, such as `desktop` or `osxkeychain`):

   ```json
   { "credsStore": "secret" }
   ```

   To use it for one registry only: `{ "credHelpers": { "registry.example.com": "secret" } }`.
3. **Run `docker login` again for every registry.** Credentials already in `config.json` under `auths`, or held by another helper, are not migrated.

Docker looks the helper up on the `PATH` of the process that runs it, so an IDE or other GUI application may need it in a system-wide directory.

### Behaviour and limits

- Entries are stored under `docker-credential::<server URL>`, for example `docker-credential::https://index.docker.io/v1/`. They appear in `secret list`, and `secret password` can read them.
- They are not shared with Docker's own `osxkeychain`, `wincred` or `secretservice` helpers.
- If the secret store is locked or unavailable, the Docker command fails with the reason. A macOS Keychain prompt raised during a build or pull is given the same time limit as for `secret` itself.
- `docker logout` of a registry with no stored entry prints a warning.
- `list` leaves out entries it cannot read, with a warning, because one failing entry would make `docker build` drop all credentials.
- Windows Credential Manager holds at most 1280 characters; a longer token is refused.
- On macOS a trailing newline in a secret is trimmed when it is read back.
- `SECRET_BACKEND` and the WSL trampoline apply as for `secret`. Under WSL, `docker-credential-secret.exe` must be on the Windows `PATH`.

### Testing it on your machine

This builds the helper from a checkout and exercises it against your **real** secret store with throwaway entries, then `docker login`, `build` and `logout` against a temporary local registry. It does not read or write your `~/.docker/config.json`, removes what it creates, and pauses before steps that can raise a keychain prompt. It needs Python 3.12+, Go, and for the Docker part a running daemon (the images `registry:2` and `httpd:2` are pulled if missing).

```sh
python3 -I scripts/docker-credential-integration.py
```

`--yes` skips the pauses, `--skip-docker` tests the protocol only, `--docker-host` names a daemon on a non-standard socket. On Windows, use `python -I scripts\docker-credential-integration.py` if `python3` is not on your `PATH`.

## Backends

| Backend | Platform | Status |
|---------|----------|--------|
| macOS Keychain (`/usr/bin/security`) | macOS | Implemented — default (see [#44](https://github.com/asnowfix/secret/issues/44)); `--keychain`/`-k` still accepted, now a no-op |
| Passwords.app (Security framework, cgo) | macOS 15+ | Implemented — opt-in via `--passwords-app`; not recommended, see below |
| Windows Credential Manager | Windows | Implemented |
| WSL trampoline → `secret.exe` / `git-credential-secret.exe` | WSL | Implemented |
| GNOME libsecret / Secret Service (D-Bus) | Linux | Implemented — unverified on a real desktop, see below |
| Passwords.app: Safari/iCloud credentials | macOS 15+ | Planned — requires code signing + entitlements ([#20](https://github.com/asnowfix/secret/issues/20)) |
| KeePassXC | macOS, Linux, Windows | Planned |

### macOS — Keychain (default)

Shells out to `/usr/bin/security` targeting `~/Library/Keychains/login.keychain-db`. This is the default macOS backend as of [#44](https://github.com/asnowfix/secret/issues/44): `Keychain.Add` passes `-T /usr/bin/security`, which grants the stored item non-interactive access to that fixed, stable binary rather than to whichever binary happened to create it. That is what makes `secret` and `git-credential-secret` able to read each other's credentials — a plain `SecItemAdd` (see PasswordsApp below) ACL-binds the item to the creating executable instead, and a cross-binary read of the password then fails.

Passwords are read with `find-generic-password -w`. That prints anything outside printable ASCII as bare hex, so output that could be such a dump is checked with a second `-g` lookup, which tells `é` apart from the password `c3a9`.

`secret list` parses `security dump-keychain` output for `svce`/`srvr` attributes, which is metadata visible without unlocking the keychain.

`-k` / `--keychain` is still accepted on every command for backward compatibility with existing scripts, but is a no-op now that `Keychain` is the default — it used to force this backend over `PasswordsApp`; it still means "use Keychain", which now happens to be true unconditionally.

### macOS — Passwords.app (opt-in, macOS 15+)

Calls `SecItemCopyMatching`, `SecItemAdd`, and `SecItemDelete` from the Security framework directly via cgo. Unlike the Keychain backend, it does not hardcode `login.keychain-db` — it searches the default keychain list, which includes iCloud-synced items.

Both `kSecClassGenericPassword` (by `kSecAttrService`) and `kSecClassInternetPassword` (by `kSecAttrServer`) are tried on reads and deletes, so browser-saved entries are returned alongside credentials added by `secret`. Writes always use `kSecClassGenericPassword`.

`secret edit` opens Passwords.app (`com.apple.Passwords`), which shows all credential types in one view.

`secret list` queries both classes with `kSecMatchLimitAll` and returns the deduplicated, sorted set of service/server names.

> **Limitation**: credentials saved by Safari are stored in the data-protection keychain with access controls that block unsigned processes. `secret` can read and write credentials it manages itself; accessing Safari-saved credentials requires a signed binary with the `keychain-access-groups` entitlement ([#20](https://github.com/asnowfix/secret/issues/20)).

> **Interop warning ([#44](https://github.com/asnowfix/secret/issues/44))**: `PasswordsApp.Add` sets no `kSecAttrAccess`, so macOS ACL-binds each item it stores to the executable that created it. A credential stored by `secret --passwords-app set ...` will fail to read back its password from `git-credential-secret`, and vice versa — the username still round-trips (attribute reads are not ACL-gated), but the password does not. This is why `Keychain` is the default; opt into `PasswordsApp` only if you don't need `secret` and `git-credential-secret` to share credentials.

Pass `--passwords-app` to any command to opt into this backend instead of the `Keychain` default:

```sh
secret --passwords-app password myservice
secret --passwords-app set myservice user pass
```

### Upgrading from a pre-#44 version

Before [#44](https://github.com/asnowfix/secret/issues/44), `PasswordsApp` was the macOS default. If you upgrade across that change, credentials stored under the old default are still there but not readable under the new one:

```
$ secret list | grep myservice
myservice
$ secret password myservice
*** keychain unavailable: ... timeout 5s ...
```

**Why**: the item is ACL-bound to the `PasswordsApp`-era binary that created it (that binding is exactly what #44 fixes going forward); `/usr/bin/security`, which the new `Keychain` default reads through, is not on that item's ACL. Both `secret login` and `secret password` for that service time out (~5s each) rather than succeeding or reporting a clean miss — the Keychain backend's `find-generic-password` needs authorization for both, unlike `PasswordsApp`'s own attribute-vs-data split. `secret list` is unaffected: it parses `security dump-keychain`, which reads metadata without needing that authorization.

**Nothing is lost, and no data is at risk**: plain `secret set -y myservice ...` against that service refuses rather than risking an overwrite, since it cannot confirm one way or the other whether a credential already exists there (the same guard issue #30 added, doing exactly its job here — it cannot tell "not there" apart from "there but unreadable", so it declines rather than guessing). `secret delete myservice`, on the other hand, succeeds even while the item is in this state — deleting does not need the data access the ACL is blocking — so a plain `secret set` does not become safe until the stale entry is removed first. The old value itself is still readable with the old backend throughout.

**Recovery** (one-time, per affected service, no new tooling required):

```sh
secret --passwords-app password myservice          # read the old value out
secret delete myservice                            # remove the ACL-bound entry (this succeeds)
secret set -y myservice <account> <password-just-read>   # re-store under the new default
```

The delete step matters: skipping it and going straight to `secret set -y` hits the refusal above, because the stale entry is still there and still unreadable to the check `set` makes first. After the three steps above, `secret password myservice` (no flag) reads it back normally, and it is readable from `git-credential-secret` too.

### Windows Credential Manager

Credentials are stored as **Generic** entries (`CRED_TYPE_GENERIC`) with machine-level persistence (`CRED_PERSIST_LOCAL_MACHINE`), making them available to all processes on the machine under the current user account.

The implementation calls `Advapi32.dll` directly via Go syscalls — no cgo, no third-party library. Passwords are stored as UTF-16LE blobs, matching Windows' native string encoding for credential data.

`secret edit` opens the built-in Credential Manager UI (`control.exe /name Microsoft.CredentialManager`) where stored entries are visible under **Windows Credentials → Generic Credentials**.

`secret list` calls `CredEnumerateW` to enumerate every `CRED_TYPE_GENERIC` credential visible to the current user, not just ones added by `secret`.

### Linux — GNOME libsecret / Secret Service (D-Bus)

Talks directly to the [Secret Service API](https://specifications.freedesktop.org/secret-service/latest/) over D-Bus (`github.com/godbus/dbus/v5`), rather than shelling out to `secret-tool` or adopting a third-party keyring library — see the implementation PR for the full comparison. This is a generic client against the spec, not a GNOME-only integration, so it should in principle also work against KWallet's `ksecretd` (which implements the same D-Bus interface) — but that has never actually been run or tested, only `gnome-keyring-daemon` has.

Credentials are tagged with `service` and `username` attributes (the same convention Python's `keyring` SecretService backend uses), stored in the default collection, and readable by other Secret-Service-aware tools.

> **Not verified on a real desktop, and only partially verified against a real daemon at all**: the maintainer has no Linux machine with a GNOME/KDE session. This backend is exercised end-to-end in CI against a real `gnome-keyring-daemon`, headless, via `dbus-run-session` (see `.github/workflows/ci.yml` and `backend/libsecret_live_test.go`), which does confirm happy-path CRUD and single-collection enumeration genuinely work against a real daemon. But CI force-`--unlock`s the daemon before the test runs, so the entire Secret Service Prompt object protocol — the mechanism behind unlocking a locked item and behind interactive consent on `Add` — has never executed against any real implementation, not just its GUI-display aspect. Nor is any of this the same as a logged-in desktop session, where the keyring may already be unlocked via PAM at login or may prompt interactively. If you hit an issue on a real desktop, especially around unlocking or prompts, please report it.

`secret edit` has no native equivalent to open on Linux (there is no single credential-manager UI guaranteed to be installed the way there is on macOS/Windows) and returns an error suggesting `secret-tool` or a keyring GUI like Seahorse instead.

### WSL trampoline

On WSL, `secret` re-execs `secret.exe` on the Windows host (see [WSL](#wsl-windows-subsystem-for-linux) above) *before* considering the Linux Secret Service backend — WSL users get the Windows Credential Manager, not a WSL-local keyring, even if one happens to be running. `git-credential-secret` shares this same trampoline logic and re-execs `git-credential-secret.exe` — its own Windows-native counterpart, not `secret.exe` — since the two binaries take different command-line protocols (`secret <subcommand> <service>` vs. `git-credential-secret <get|store|erase>`).

## Building

```sh
go build .        # local binary
go install .      # install to $GOPATH/bin
```

Requires Go 1.26+ (on Windows, upgrade an older one with `winget upgrade --id GoLang.Go -e` from an elevated terminal). For full contributor setup (Windows winget commands, local CI parity, PR workflow) see [CONTRIBUTING.md](CONTRIBUTING.md).

## Reporting Issues

File a bug report or feature request at [github.com/asnowfix/secret/issues/new/choose](https://github.com/asnowfix/secret/issues/new/choose). When reporting a bug, include the output of `secret version` and your OS version.
