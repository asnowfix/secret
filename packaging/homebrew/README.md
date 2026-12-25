# Homebrew formula (source build)

`secret.rb` builds `secret`, `git-credential-secret` and `docker-credential-secret`
from the `v0.4.1` GitHub source tarball with `go build` (`depends_on "go" => :build`,
`std_go_args`). It injects the version the same way `.goreleaser.yaml` does
(`-X github.com/asnowfix/secret/cmd.version=v<version>` for `secret` and
`docker-credential-secret`; `git-credential-secret` gets none, as in goreleaser).

Background and the choice of formula over cask: `docs/packaging/research-homebrew-macports.md`
and issue #100. Nothing here is submitted to Homebrew and no tap repo exists yet.

## The `test do` block

All checks work with no keychain, D-Bus session or network:

- `secret version` prints `v<version>`.
- `docker-credential-secret version` prints `docker-credential-secret (github.com/asnowfix/secret) v<version>`.
- `SECRET_BACKEND=no-such-backend secret password x` exits 1 and names the rejected value.
- `echo | docker-credential-secret get` exits 1 with `no credentials server URL`, before any
  secret store is opened (`cmd/docker-credential-secret/main_test.go` relies on the same property).
- `git-credential-secret` with no operation exits 1 with its usage line. It has no version flag,
  so this only proves the right binary was installed.

## Validating on Linux

Needs Docker. Run from the repository root:

```sh
docker run --rm -v "$PWD/packaging/homebrew:/formula:ro" ghcr.io/homebrew/brew:latest bash -ec '
brew tap-new --no-git local/secret
brew trust local/secret
cp /formula/secret.rb "$(brew --repository local/secret)/Formula/secret.rb"
brew style local/secret/secret
brew audit --strict --new --online local/secret/secret
HOMEBREW_NO_INSTALL_FROM_API=1 brew install --build-from-source local/secret/secret
brew test local/secret/secret
'
```

`brew trust` is needed because current Homebrew refuses to load formulae from an untrusted
tap. Drop that line if your brew is older and reports no such command. The whole run takes
about 90 seconds once the image is pulled.

Result on 2026-12-24 (Homebrew 7.0.22, `ghcr.io/homebrew/brew:latest`, x86_64 Linux,
formula at `v0.4.1`): `brew style` (no offenses), `brew audit --strict --new --online`
(no output, exit 0), `brew install --build-from-source` (built in 22 s, three binaries
linked into `bin`) and `brew test` all passed.

Observed warnings, not failures: brew prints "building from source is not supported" and
"Tier 3 configuration" for the container, and a Landlock warning about network denial
(kernel ABI 8 found, 10 wanted).

## CI

`.github/workflows/homebrew.yml` runs style, audit, build from source and `brew test` on
Linux, Intel macOS and Apple Silicon macOS whenever `packaging/homebrew/` changes. On macOS
it then stores, reads and deletes a throwaway Keychain entry with the brew-built binary,
which `brew test` cannot do in its sandbox. It builds the released tag the formula names,
not the code in the pull request.

## Releases

The formula's `sha256` is that of the tag's source tarball, so use `vX.Y.Z` tags and never
move or re-create a published one. Fix a bad release with a new version.

## What Linux does not cover

- The darwin cgo build. `backend/passwords_app.go` links the Security and CoreFoundation
  frameworks; the Linux build compiled none of it, and the formula sets no `CGO_ENABLED`,
  so on macOS it relies on Go's default (cgo on for a native darwin build).
- Keychain and Passwords.app behaviour.
- Gatekeeper and quarantine behaviour of a source-built binary (still an inference, see
  section 3.4 of the research note).
- Bottles, and any Apple Silicon or Intel difference.
- That `brew test` passes inside the macOS test sandbox.
- Whether `--new` online checks (for example repository notability) behave the same for a
  tap formula as for a homebrew-core submission; the Linux run audited a local tap.

The formula is not restricted to macOS, so it also installs on Linux. That is what made the
validation above possible; the Linux build has no cgo and uses the Secret Service backend.

Rerun the same commands on a Mac with brew installed (without the Docker wrapper) as part of #102.
