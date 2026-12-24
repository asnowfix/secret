# Research: publishing `secret` on Homebrew and MacPorts (state as of 2026-12-24)

## What was asked

What it takes, as of December 2026, to publish the Go CLI `secret` (https://github.com/asnowfix/secret, Apache-2.0) on Homebrew and on MacPorts, checked against current official documentation. This file is reference material for whoever builds the packaging. It makes no decisions.

## Scope and method

- Read: docs.brew.sh pages, the Homebrew/homebrew-core and Homebrew/homebrew-cask repositories (file trees and CONTRIBUTING / PR template), brew.sh release posts, goreleaser.com docs and goreleaser source (`internal/pipe/cask/cask.go`), guide.macports.org, man.macports.org, macports.org, and the macports/macports-ports and macports/macports-base repositories (raw files and trees).
- Local repo read: `.goreleaser.yaml` and `go.mod` on `main`, plus `backend/passwords_app.go` in the `packaging-macos` worktree (branch `packaging-macos-linux-prep`, HEAD `ad5f610`). This worktree already has `docs/`; this file is the only file added.
- Several documentation pages returned 404 or were truncated. Those gaps are listed in "What could not be established". Where the WebFetch tool returned a paraphrase rather than verbatim text, this is marked "(fetched paraphrase)" and should be checked against the page before quoting it elsewhere.
- Tree and API checks were run on 2026-12-24. Results can change after that date.

Project facts (from the repo and GitHub API, 2026-12-24):
- `go.mod`: `go 1.26.0`. Module `github.com/asnowfix/secret`.
- `backend/passwords_app.go` contains `#cgo LDFLAGS: -framework Security -framework CoreFoundation`. Darwin builds therefore need cgo enabled.
- `.goreleaser.yaml` (`version: 2`) defines builds for `secret`, `git-credential-secret` and `docker-credential-secret` on darwin (CGO_ENABLED=1), linux and windows. It publishes to Scoop (`asnowfix/scoop-secret`) and winget. It has no `brews` or `homebrew_casks` section.
- Repo metadata (GitHub API): created 2026-05-26; 3 stars, 0 forks, 3 watchers; license Apache-2.0; no homepage.
- Latest release: `v0.4.1`, published 2026-12-24T07:42:54Z. Assets: `secret_v0.4.1_{darwin_amd64,darwin_arm64,linux_amd64,linux_arm64}.tar.gz`, `secret_v0.4.1_windows_amd64.zip`, `checksums.txt`.
- `asnowfix/homebrew-secret` does not exist (GitHub API returns 404 for `repos/asnowfix/homebrew-secret`).
- `go.sum` has 58 lines, which is 29 distinct module paths. No `vendor/` directory exists.

---

## Summary table

Verdict key: **Confirmed**, **Wrong**, **Partly** (some of the claim holds), **Unconfirmed** (the docs read do not settle it), **Inference** (reasoned from the sources, not stated in them).

| # | Claim (from checklist) | Verdict | Key source |
|---|---|---|---|
| 1a | homebrew-core has numeric notability thresholds | Confirmed: 75 stars or 30 forks or 30 watchers; self-submission 225/90/90; repo age at least 30 days | [Package-Acceptance-Policy](https://docs.brew.sh/Package-Acceptance-Policy) |
| 1b | `secret` meets homebrew-core thresholds today | **Not met** on metrics (3 stars, 0 forks, 3 watchers vs 75/30/30; self-submission bar 225/90/90). Age (about 212 days) is met. | GitHub API; policy above |
| 1c | Custom tap (`homebrew-<name>`, `brew tap asnowfix/<name>`) is the standard alternative | Partly: the docs describe the tap naming and command form and say taps "can be created by anyone"; they do not call it "the standard alternative" in the pages read | [How to Create and Maintain a Tap](https://docs.brew.sh/How-to-Create-and-Maintain-a-Tap) |
| 1d | Generic-word formula names are restricted | Unconfirmed: no generic-name rule found in the pages read; the policy only covers searchability/disambiguation | [Package-Acceptance-Policy](https://docs.brew.sh/Package-Acceptance-Policy) |
| 1e | AI-assistance disclosure in PR template | Confirmed | [PR template](https://github.com/Homebrew/homebrew-core/blob/HEAD/.github/PULL_REQUEST_TEMPLATE.md); [CONTRIBUTING.md](https://github.com/Homebrew/homebrew-core/blob/HEAD/CONTRIBUTING.md) |
| 2a | `secret` (and `secrets`, `git-credential-secret`, `docker-credential-secret`) is not a formula in homebrew-core | Confirmed for all four names (no file match in the homebrew-core tree; formulae API 404 for `secret.json`) | Tree check; [formulae API](https://formulae.brew.sh/api/formula/secret.json) |
| 2b | Not a cask in homebrew-cask | Confirmed (no `secret.rb` or `secrets.rb` in the cask tree; cask API 404 for `secret.json`) | Tree check; [cask API](https://formulae.brew.sh/api/cask/secret.json) |
| 2c | Not a port in macports-ports | Confirmed for `secret`, `git-credential-secret`, `docker-credential-secret`. **`secrets` is taken**: `gnome/secrets` (GNOME "Secrets", `gitlab.setup World secrets 9.4`). `sysutils/pbsecret` also exists. | Tree check of [macports-ports](https://github.com/macports/macports-ports); [gnome/secrets Portfile](https://github.com/macports/macports-ports/blob/master/gnome/secrets/Portfile) |
| 3a | goreleaser `brews` is deprecated in favour of `homebrew_casks` | Confirmed, with a version conflict between two goreleaser pages (see section 3) | [homebrew_formulas (deprecated)](https://goreleaser.com/customization/homebrew_formulas/); [deprecations](https://goreleaser.com/deprecations/) |
| 3b | Homebrew casks in goreleaser v2 | Confirmed: `homebrew_casks` introduced in v2.10 per the goreleaser docs source | [homebrew_casks](https://goreleaser.com/customization/homebrew_casks/) |
| 3c | Unsigned casks are deprecated and casks failing Gatekeeper are disabled in September 2026 | Confirmed as announced (5.0.0, 6.0.0 posts). **Outcome after September 2026 not established.** | [brew.sh 5.0.0](https://brew.sh/2025/11/12/homebrew-5.0.0); [brew.sh 6.0.0](https://brew.sh/2026/06/11/homebrew-6.0.0/) |
| 3d | Casks must be signed/notarised; xattr hook is the goreleaser workaround | Signing sentence is in the goreleaser docs ("Casks are supposed to be signed, even if they are coming from a tap"); the xattr workaround is documented there, with a caution. Homebrew's own Cask Cookbook does not contain the signing sentence. | [goreleaser homebrew_casks](https://goreleaser.com/customization/homebrew_casks/); [Cask Cookbook](https://docs.brew.sh/Cask-Cookbook) |
| 3e | A source-built formula avoids the Gatekeeper/quarantine problem | Inference only; not stated in the docs read | See section 3 |
| 4a | `std_go_args` with `output:` and `ldflags:` for multiple binaries | Confirmed (syntax from the docs; a formula example uses it) | [Language-Specific Formulae](https://docs.brew.sh/Language-Specific-Formulae) |
| 4b | `test do` should avoid needing real keychain; invalid-credential tests preferred over mocks | Confirmed (general guidance). Keychain-specific guidance: none found. | [Formula Cookbook](https://docs.brew.sh/Formula-Cookbook) |
| 4c | `brew audit --strict --online`, `brew style`, `brew test` | Confirmed (commands named in docs). Whether they run on Linux for a formula with darwin-only paths: not stated. | [Formula Cookbook](https://docs.brew.sh/Formula-Cookbook); [CONTRIBUTING.md](https://github.com/Homebrew/homebrew-core/blob/HEAD/CONTRIBUTING.md) |
| 4d | Linux validation via Homebrew Docker image | Confirmed that the image exists and is the Linux CI environment (`ghcr.io/homebrew/brew:latest`). Coverage of macOS-only code: not documented. | CONTRIBUTING.md |
| 5a | goreleaser cross-repo token needs content-write on the tap | Confirmed | [homebrew_casks](https://goreleaser.com/customization/homebrew_casks/) |
| 5b | `skip_upload` | Confirmed: `true` skips; `auto` skips for prerelease tags | [homebrew_casks](https://goreleaser.com/customization/homebrew_casks/); `cask.go` |
| 5c | Behaviour when the tap repo does not exist | Unconfirmed in docs. Source shows no create-if-missing step; the upload error is returned, not skipped. Not run. | `internal/pipe/cask/cask.go` (see section 5) |
| 6a | `golang-1.0` PortGroup with `go.setup github.com/asnowfix/secret <ver> v` | Confirmed | [golang PortGroup](https://guide.macports.org/chunked/reference.portgroup.html); `_resources/port1.0/group/golang-1.0.tcl` |
| 6b | `go.vendors` needed for offline build; `go.offline_build` | Confirmed: default is `go.offline_build true`; `no` is used by `devel/goreleaser` | `golang-1.0.tcl`; `devel/goreleaser/Portfile` |
| 6c | `go2port` exists, generates `go.vendors` | Confirmed (`sysutils/go2port`). Lockfile types per README differ from checklist (README lists `go.mod`, `glide.lock`, `Gopkg.lock`, `GLOCKFILE`; `go.sum` is not listed). Runs on Linux: unconfirmed. | [go2port README](https://github.com/amake/go2port) |
| 6d | Checksums required (rmd160/sha256/size) | Partly: `checksums` is a required field (lint error if missing). Lint recommends rmd160 + sha256; `size` is only recommended under `--nitpick`. | `portlint_run.tcl`; `portchecksum.tcl` |
| 6e | Category choice | Partly: `security` exists (e.g. `gopass`, `pass`, `keepassxc`); the choice itself is a maintainer decision | macports-ports tree |
| 6f | `maintainers` syntax | Confirmed (examples and lint rules) | `portlint_run.tcl`; `sysutils/go2port/Portfile` |
| 6g | `port lint --nitpick` | Confirmed (man page). CI runs `port -q lint` without `--nitpick`. | [man port-lint](https://man.macports.org/port-lint.1.html); `.github/workflows/main.yml` |
| 6h | Local ports tree via `sources.conf` | Confirmed | [Local Portfile Repositories](https://guide.macports.org/chunked/development.local-repositories.html) |
| 6i | Submission via GitHub PR preferred over Trac | Confirmed | [Contributing to MacPorts](https://guide.macports.org/chunked/project.contributing.html) |
| 6j | CI on such PRs | Confirmed: runs `port -q lint` on changed subports, then builds, on macos-15 and macos-26 | `.github/workflows/main.yml` in macports-ports |
| 6k | MacPorts has no notability bar | Unconfirmed as an absence. The contributing guide states no notability rule; a 2022 mailing-list thread asked the question and was not read in full. | [Contributing to MacPorts](https://guide.macports.org/chunked/project.contributing.html) |
| 6l | Portfile lintable without macOS | Partly: MacPorts supports non-macOS only "experimentally" (install from source). Whether `port lint` works on Linux here: not tested. | [macports.org install](https://www.macports.org/install.php) |
| 7a | cgo against Apple frameworks in MacPorts | Partly: `go_toolchain` has per-Go-version `min_darwin` table (1.26 -> darwin 21 / macOS 12). Specific cgo/SDK/deployment-target handling for `secret`: unconfirmed. | `_resources/port1.0/group/go_toolchain-1.0.tcl` |
| 7b | Buildbot macOS/arch coverage | Unconfirmed: guide defers to "the list of builders"; architectures not stated | [Buildbot](https://guide.macports.org/chunked/development.buildbot.html); [install page](https://www.macports.org/install.php) |
| 8 | Extra items (homepage, license, description, livecheck, etc.) | Confirmed (required-field list in lint; see section 6) | `portlint_run.tcl` |

---

## 1. Homebrew core: notability and acceptance

### 1.1 Thresholds (confirmed)

Source: [docs.brew.sh/Package-Acceptance-Policy](https://docs.brew.sh/Package-Acceptance-Policy), section "Notability" (quoted via the fetch tool; verify wording against the page):

- Standard threshold: "at least 30 forks, 30 watchers or 75 stars."
- Self-submission threshold: "the higher bar of 90 forks, 90 watchers, or 225 stars applies to a submission by the repository owner or by a commit author whose email is at the package's homepage, url, or head domain."
- Age: "A code repository less than 30 days old is normally not eligible."
- Scope: metrics apply to "the canonical upstream repository".
- "Repository-specific exceptions may apply when these metrics do not represent the software's actual use or maintenance prospects."
- Self-submission without a public repo: not rejected automatically, but the author must give notability evidence in the PR.

[docs.brew.sh/Acceptable-Formulae](https://docs.brew.sh/Acceptable-Formulae) says the shared policy "also applies" and has no thresholds of its own. Its Forks section says: "A separately named fork may be eligible when its name clearly distinguishes it from the original project."

### 1.2 Does `secret` meet them (2026-12-24)

| Criterion | Requirement | `asnowfix/secret` | Met? |
|---|---|---|---|
| Stars | 75 (self-submission: 225) | 3 | No |
| Forks | 30 (self-submission: 90) | 0 | No |
| Watchers | 30 (self-submission: 90) | 3 | No |
| Age | at least 30 days | created 2026-05-26 | Yes |

Source for repo data: GitHub API `repos/asnowfix/secret`. The submitter is the repo owner, so the self-submission bar applies. Under the numeric rules, `secret` is not eligible for homebrew-core today. The policy allows repository-specific exceptions, but these are at maintainer discretion and not documented as available on request. Note: the policy says the metrics "apply to the canonical upstream repository". The GitHub API data above is for that repository.

### 1.3 Maintainer discretion

[Package-Acceptance-Policy](https://docs.brew.sh/Package-Acceptance-Policy), section "Maintainer discretion" (fetch paraphrase): new submissions "may be held to a higher standard than existing packages because accepting a package creates an ongoing maintenance commitment."

### 1.4 Generic or colliding names (unconfirmed)

The pages read do not state a rule on generic names. The closest text is "Searchability and disambiguation remain in scope because users must be able to identify the correct package for known software." (Package-Acceptance-Policy, section "Discoverability and searchability"). Whether a generic name like `secret` would be refused for that reason is not established by these sources.

### 1.5 AI-assistance disclosure (confirmed)

PR template ([.github/PULL_REQUEST_TEMPLATE.md](https://github.com/Homebrew/homebrew-core/blob/HEAD/.github/PULL_REQUEST_TEMPLATE.md)) contains the checkbox:

> "I did not use AI/LLM to create this PR, or I disclosed the tool/model below and reviewed its output; every commit has a human author or co-author and I will answer maintainer questions and review comments myself without AI/LLM."

and the comment: "If AI was used, explain below how it was used and how you verified the changes. Non-maintainers may only have one AI-assisted PR open at a time."

[CONTRIBUTING.md](https://github.com/Homebrew/homebrew-core/blob/HEAD/CONTRIBUTING.md), section "Artificial intelligence"/large language model (AI/LLM) usage, requires disclosure "in the initial issue or pull request", human review before asking others to review, every commit to have a human author or Co-authored-by, and answers to maintainer questions without AI/LLM.

Note: the commit-attribution rule in homebrew-core (human author or co-author) is separate from this repo's rule against `Co-Authored-By` trailers. Anyone preparing a homebrew-core PR should read both before choosing trailers.

### 1.6 Custom tap

- Naming: "If hosted on GitHub, we recommend that the repository's name start with `homebrew-`" (so `brew tap user/repo` works). Command: `brew tap user/repository`. Source: [How to Create and Maintain a Tap](https://docs.brew.sh/How-to-Create-and-Maintain-a-Tap).
- The same page sets no notability requirement for taps and says taps "can be created by anyone".
- Homebrew 6.0.0 (fetch paraphrase): "taps (and tap-qualified formulae and casks) [must] be explicitly trusted before their code is evaluated or run"; official taps are trusted by default. This affects end users of a third-party tap. Source: [brew.sh 6.0.0](https://brew.sh/2026/06/11/homebrew-6.0.0/).

---

## 2. Name collisions

### 2.1 Homebrew

- `Formula/` in homebrew-core is sharded by first letter (`Formula/s/...`). The full recursive tree (9,580 paths on 2026-12-24) contains no file named `secret.rb`, `secrets.rb`, `git-credential-secret.rb` or `docker-credential-secret.rb`. Near matches include `Formula/s/secretspec.rb`, `Formula/g/git-secret.rb`, `Formula/d/detect-secrets.rb`, `Formula/g/git-credential-libsecret.rb`, `Formula/d/docker-credential-helper.rb`.
- [formulae.brew.sh/api/formula/secret.json](https://formulae.brew.sh/api/formula/secret.json): HTTP 404.
- homebrew-cask recursive tree (8,089 paths): no `secret.rb` or `secrets.rb`. Near match: `Casks/s/secretive.rb`.
- [formulae.brew.sh/api/cask/secret.json](https://formulae.brew.sh/api/cask/secret.json): HTTP 404.

### 2.2 MacPorts

The macports-ports recursive tree (60,559 paths) was searched for `Portfile`s under directories named `secret`, `secrets`, `git-credential-secret`, `docker-credential-secret` or `pbsecret`.

- `secret`, `git-credential-secret`, `docker-credential-secret`: no port.
- `secrets`: **taken**. `gnome/secrets/Portfile` uses `gitlab.setup World secrets 9.4`. The port name is not set explicitly in the excerpt read, so it is most likely `secrets` by the golang/gitlab default. Not verified on ports.macports.org.
- `pbsecret`: `sysutils/pbsecret/Portfile` exists.
- Other `*secret*` ports: `devel/git-secret`, `python/py-gsecrets`, `games/no-more-secrets`, and others (full list from the tree check).

---

## 3. Formula vs cask (Homebrew) and the signing question

### 3.1 goreleaser `brews` vs `homebrew_casks`

- [goreleaser homebrew_formulas (deprecated)](https://goreleaser.com/customization/homebrew_formulas/): "Deprecated in v2.10." Replacement: "Homebrew Casks should be used instead." The page says generated formulae "will not be accepted in any of the official homebrew repositories." It does not give a removal version.
- [goreleaser deprecations](https://goreleaser.com/deprecations/): lists `brews` as deprecated "since v2.10 (soft), since v2.16" with "we now have a `homebrew_casks` section!"

Conflict: the formula page says v2.10; the deprecations page says soft in v2.10 and full in v2.16. Both agree on the replacement. No removal version is given.

- `homebrew_casks` introduced in v2.10 (goreleaser docs source for the cask page). Latest goreleaser release at check time: v2.20.7 (GitHub API).

### 3.2 Homebrew's Gatekeeper and signing policy (partly confirmed; outcome unknown)

- [brew.sh 5.0.0 (2025-11-12)](https://brew.sh/2025/11/12/homebrew-5.0.0), as quoted by the fetch tool:
  - "Casks without codesigning are deprecated"
  - "We will disable all Homebrew/homebrew-cask casks that fail Gatekeeper checks in September 2026."
  - "`--no-quarantine` and `--quarantine` flags have been deprecated"
  - The post gives "September 2026" with no day.
- [brew.sh 6.0.0 (2026-06-11)](https://brew.sh/2026/06/11/homebrew-6.0.0/): "Casks that fail macOS Gatekeeper checks, deprecated in 5.0.0, remain on track to be disabled in September 2026." It does not mention signing or notarisation.
- [docs.brew.sh/Acceptable-Casks](https://docs.brew.sh/Acceptable-Casks): "On macOS, apps, installers and other executable artefacts that Gatekeeper can assess must pass Homebrew's Gatekeeper checks" and "must not require System Integrity Protection or Gatekeeper to be disabled or bypassed."

**Not established:** what happened at the September 2026 deadline. No official post-deadline page was found. A third-party search summary reported a disable date of 2026-09-01 for affected casks; this is not from an official source and is not relied on here. Whether the deadline applies to third-party taps (as opposed to homebrew-cask) is not stated in the sources read.

### 3.3 Signing and the xattr workaround (goreleaser docs)

[goreleaser homebrew_casks](https://goreleaser.com/customization/homebrew_casks/), section "Signing and Notarizing":

> "Casks are supposed to be signed, even if they are coming from a tap."

> "GoReleaser can sign and notarize both binaries and apps, but Apple charges a yearly fee for that."

The same page gives a `post` `install_steps` example that runs `xattr -dr com.apple.quarantine` on the staged binary inside `on_macos do ... end`, with this caution: "Use of `xattr` to bypass Gatekeeper circumvents macOS security protections designed to verify software authenticity." It also says Apple "may remove" that bypass in future macOS versions, and recommends signing and notarising.

Note: the goreleaser deprecations page says `homebrew_casks.hooks.post.install` is deprecated "since v2.19" in favour of `postflight_steps`, while the cask docs example still uses `hooks: post: install_steps:`. The two pages are not fully consistent on key names. Check the current `homebrew_casks` docs page before writing any hook.

Homebrew's own [Cask Cookbook](https://docs.brew.sh/Cask-Cookbook) does not contain the sentence "Casks are supposed to be signed" (the fetch tool checked). It says "Official macOS casks must also meet the Gatekeeper requirement."

### 3.4 Formula built from source (inference)

The sources read do not state whether a formula that builds locally on the user's machine avoids Gatekeeper/quarantine issues. This is an inference: the Homebrew policies above concern casks ("apps, installers and other executable artefacts"). A source formula is not a downloaded, unsigned binary, so the cask policy does not obviously apply. This is not documented and needs checking before it is relied on.

### 3.5 Formula vs cask for this project

Facts:
- `secret` is a cgo program on darwin (`backend/passwords_app.go`, Security and CoreFoundation frameworks), and `.goreleaser.yaml` ships unsigned darwin binaries.
- A cask would distribute the goreleaser-built darwin binaries. The docs say casks are supposed to be signed, and the goreleaser workaround is the xattr hook.
- A source formula builds on the user's machine with `depends_on "go" => :build`.

The docs do not decide between these. Choosing between them is a maintainer decision (see "Needs a maintainer decision").

### 3.6 Source formula patterns (quoted from homebrew-core)

Homebrew's [Language-Specific Formulae](https://docs.brew.sh/Language-Specific-Formulae) documents:

> `system "go", "build", *std_go_args(output: bin/"foo", ldflags: "-X main.version=#{version}", tags: ["feature"]), "./cmd/foo"`

It says `std_go_args` "sets `-trimpath` and writes the executable to `bin/name` by default", and that `output:`, `ldflags:`, `gcflags:` and `tags:` accept strings or arrays of strings. It also says: "If upstream supplies vendored dependencies, build with `-mod=vendor` and omit the module download step."

A live homebrew-core Go formula, `Formula/g/git-credential-oauth.rb` ([file](https://github.com/Homebrew/homebrew-core/blob/HEAD/Formula/g/git-credential-oauth.rb)), uses `depends_on "go" => :build`, `deny_network_access!`, a `def fetch` that runs `go mod download`, and `system "go", "build", *std_go_args(ldflags: "-X main.version=#{version}")`. Its `bottle do` block lists arm64 macOS (Golden Gate, Tahoe, Sequoia), arm64 Linux and x86_64 Linux, and no x86_64 macOS entry. This is one example, not a rule.

---

## 4. Formula testing and validation

### 4.1 `test do`

[Formula Cookbook](https://docs.brew.sh/Formula-Cookbook), section "Add a test to the formula" (fetch paraphrase):
- Tests "should not need user input and should check basic functionality".
- `foo --version` and `foo --help` are called "bad" tests, but "a bad test is better than no test at all."
- For software needing credentials, a VM or a container, the page suggests trying to connect with invalid credentials and confirming the failure, which "is preferred over mocking a dependency."
- On macOS the test sandbox allows Unix socket connections within `testpath`, "even when the formula disables network access for tests."

The `git-credential-oauth` example's test asserts a version string from `-verbose` output (`assert_match "git-credential-oauth #{version}", shell_output(...)`). No documented pattern exists for keychain-backed CLIs. No keychain-specific guidance was found. Whether `secret` has a subcommand that runs without touching the keychain was not checked here.

### 4.2 Commands

- `brew audit --strict --online` (Formula Cookbook, "Audit the formula"); new formulae: `brew audit --new --formula foo`.
- `brew style` runs `FormulaAudit/TestResource` for homebrew-core formulae (Formula Cookbook).
- `brew test foo` runs the `test do` block (Formula Cookbook).
- `HOMEBREW_NO_INSTALL_FROM_API=1 brew install --build-from-source <formula>` appears in the PR template and CONTRIBUTING as the local build step.

### 4.3 Linux validation

- [CONTRIBUTING.md](https://github.com/Homebrew/homebrew-core/blob/HEAD/CONTRIBUTING.md), "Homebrew Docker container": "Linux CI runs on a Docker container running Ubuntu." Command: `docker run --interactive --tty --rm --pull always ghcr.io/homebrew/brew:latest /bin/bash`. CONTRIBUTING says the container can be used "to emulate the CI environment" for Linux CI failures.
- [Homebrew on Linux](https://docs.brew.sh/Homebrew-on-Linux): does not say whether Linux can validate formulae.
- [Support Tiers](https://docs.brew.sh/Support-Tiers): Linux Tier 1 is "ARM64/AArch64 or Intel x86_64 with SSSE3 support".
- [BrewTestBot](https://docs.brew.sh/BrewTestBot): tap test-bot workflows run "on macOS and Linux runners to build bottles". It does not say bottle platforms.

Does not cover (for the darwin side), as far as the sources say:
- Compilation with cgo against Apple's Security and CoreFoundation frameworks (`backend/passwords_app.go`).
- Behaviour of the macOS Keychain backend (`/usr/bin/security`) and of `passwords_app`.
- Darwin bottles (built on macOS runners) and Intel vs Apple Silicon bottles.
- Any macOS-conditional part of a formula, which is not exercised on Linux. The Formula Cookbook describes OS-conditional syntax (for example top-level `depends_on :linux` and `uses_from_macos`); how `brew audit` treats the macOS branch on Linux is not stated.
- Gatekeeper or quarantine behaviour.

---

## 5. goreleaser automation of a tap (Homebrew cask via goreleaser)

Sources: [homebrew_casks](https://goreleaser.com/customization/homebrew_casks/) and `internal/pipe/cask/cask.go` in goreleaser/goreleaser (main, fetched 2026-12-24).

- Token: "You must use a separate token with content write privileges for the tap repository." (The default GitHub Actions token does not work for another repo.) `repository.token` is optional and used only if it differs from the GoReleaser token. Source: goreleaser docs; `cask.go` calls `client.NewIfToken(ctx, cl, brew.Repository.Token)`.
- `skip_upload`: in `cask.go`, `"true"` skips with "brew.skip_upload is set"; `"auto"` skips when `ctx.Semver.Prerelease != ""`.
- No `repository.name`: the pipe skips with "homebrew_casks.repository.name is not set" (`cask.go`, `doRun`).
- Missing tap repo: the docs do not say. In `cask.go`, `doPublish` calls `cl.CreateFile(...)` and returns its error if it fails; there is no create-repository step in the code read. Whether the overall release fails, and the exact error, were not established (not run).
- Private-repo downloads: `HOMEBREW_GITHUB_API_TOKEN` must be set by each user (docs, private-repo example); Homebrew 5.1.14 scrubs this variable during cask evaluation, per the docs.
- The repo's current `.goreleaser.yaml` uses `scoops` and `winget` blocks with `skip_upload: auto` and `repository.owner: asnowfix`. It has no Homebrew block. Adding one is not covered here.

---

## 6. MacPorts

### 6.1 The golang-1.0 PortGroup

Sources: [guide.macports.org, PortGroups, golang (5.10.4)](https://guide.macports.org/chunked/reference.portgroup.html) and the PortGroup file `_resources/port1.0/group/golang-1.0.tcl` in macports-ports.

- Usage: `PortGroup golang 1.0` then `go.setup github.com/author/project 1.0.0 v`. The guide describes `go.setup domain/author/project version [tag_prefix] [tag_suffix]`, and says the github.com or bitbucket.org domain gets the matching PortGroup applied.
- For `github.com/asnowfix/secret` the version and tag prefix `v` would follow the release tag. The current tag is `v0.4.1`.
- Live example, `devel/goreleaser/Portfile`: `go.setup github.com/goreleaser/goreleaser 2.20.6 v`, `go.offline_build no`, `go.toolchain_min 1.27.0`, `platforms` via the PortGroup, `checksums` with rmd160/sha256/size.
- `go.offline_build` defaults to `true` in `golang-1.0.tcl`. With the default, build dependencies come from `go.vendors`. The `devel/goreleaser` port uses `no`, which lets Go fetch modules during the build. This is an option choice; the guide does not say which is preferred.
- `go.vendors`: quoted guide text: "Note that `go.vendors` cannot be used with dependencies hosted outside of GitHub and Bitbucket." The PortGroup header also maps `golang.org/x/...` and `gopkg.in/...` to GitHub.
- `go.toolchain_min`: the PortGroup header says a port "that cannot be built with an arbitrarily old Go should say so" and the value "may be written however go.mod writes it". `secret`'s `go.mod` says `go 1.26.0`.
- `platforms darwin freebsd linux` and `supported_archs arm64 i386 x86_64` are set by the PortGroup.
- `depends_build port:go`. Packaged Go toolchains: `lang/go-1.20` through `lang/go-1.27` exist in the tree (`lang/go` is a wrapper).
- Default `build.cmd`: a search summary (from guide-test) says the default is `go build`; this was not verified in the full reference. Building three `main` packages (root, `cmd/git-credential-secret`, `cmd/docker-credential-secret`) with the PortGroup has not been established from the docs read.

### 6.2 go2port

- Port: `sysutils/go2port` (in the tree with version `20261023`). Install by `sudo port install go2port`, or `go get github.com/amake/go2port` ([README](https://github.com/amake/go2port)).
- Usage: `go2port get <package> <version>` prints a portfile template. `go2port update <name> <version>` rewrites an existing portfile.
- README on lockfiles: "currently `go.mod`, `glide.lock`, `Gopkg.lock`, or `GLOCKFILE`." `go.sum` is not listed in the README. The checklist said go2port reads go.sum; the README does not say so.
- README on checksums: "If the project is hosted on GitHub or Bitbucket, go2port will automatically calculate the checksums for the main distfile." It does not say how `go.vendors` checksums are computed or whether network access is needed.
- Limitations (from a search summary of trac ticket #61192): generated go.vendor checksums have been reported not to match MacPorts' computation, and custom domains are unsupported. This ticket was not read in full and may be out of date.
- Running on Linux: the README does not mention platform requirements. Not tested here.

### 6.3 Checksums

From the MacPorts base source ([`portchecksum.tcl`](https://github.com/macports/macports-base/blob/master/src/port1.0/portchecksum.tcl) and [`portlint_run.tcl`](https://github.com/macports/macports-base/blob/master/src/port1.0/portlint_run.tcl)):
- Known types: md5, sha1, rmd160, sha256, blake3, size.
- Default types recommended when none are given: rmd160, sha256, size.
- Secure types: rmd160, sha256, blake3. Lint warns "checksum type is insecure on its own" when no secure type is used.
- Lint: `checksums` is in `lint_required` (error if absent). Missing recommended types (rmd160, sha256) produce a warning unless `blake3` is used. `size` is only flagged under `--nitpick`.
- The guide's new-port example shows rmd160, sha256, size ([Portfile style, 4.8.1](https://guide.macports.org/chunked/development.practices.html)). The guide does not state a required set in a dedicated section (fetch read).

### 6.4 Required fields, categories, maintainers

From `portlint_run.tcl` (`lint_required`): name, version, description, long_description, categories, maintainers, platforms, homepage, master_sites, checksums, license. Missing any is a lint error.

- Categories: `categories` must be non-empty; the first is the primary category. Existing category `security` contains `gopass`, `pass`, `keepassxc`, `1password-cli` and others (macports-ports tree). The choice between `security` and `sysutils` is a maintainer decision.
- Maintainers syntax, from existing ports:
  - `maintainers {amake @amake} openmaintainer` (sysutils/go2port)
  - `maintainers {gmail.com:herby.gillot @herbygillot} openmaintainer` (devel/goreleaser)
- Lint rules (`portlint_run.tcl`): `openmaintainer` without any other maintainer is an error; `nomaintainer` combined with others is an error; full `@macports.org` addresses for no/open maintainer give warnings; an email should be obfuscated as `domain:localpart`.
- Lint treats `maintainers` as a required field. Guide section 7.3.3 says becoming a port maintainer needs "An email address and a GitHub account" and does not need commit access.

### 6.5 Lint

- [`port lint`](https://man.macports.org/port-lint.1.html): "port lint checks the Portfile of a given port for potential errors." `--nitpick`: "Enables additional checks that are mostly whitespace-related and best practices." The man page examples include "all mandatory properties are present" and "all dependencies actually exist".
- macports-ports CI (`.github/workflows/main.yml`) runs `port -q lint <subport>` for changed subports (no `--nitpick`), then builds. Runners: `macos-15` and `macos-26`.
- The contributing guide, step 1 of "New Ports": "Please fix any warnings and errors." The command text did not survive the fetch; it is not confirmed from the guide that `--nitpick` is required.

### 6.6 Submission

[Contributing to MacPorts, 7.3](https://guide.macports.org/chunked/project.contributing.html):
- "The GitHub pull request method is strongly preferred over submitting Trac tickets."
- New port: lint first; then "Either submit the new port through a pull request on GitHub" or "create a Trac ticket" (type `submission`, component `ports`, attaching the Portfile).
- "If your ticket or pull request doesn't receive any attention within a few days you may send an email to" macports-dev.
- The guide does not mention AI-generated contributions or notability.

Local testing: [Local Portfile Repositories](https://guide.macports.org/chunked/development.local-repositories.html): add `file:///path/to/ports` before the rsync URL in `sources.conf`; put the Portfile at `<category>/<port>/Portfile`; run `portindex` in the tree directory.

### 6.7 Notability (unconfirmed as an absence)

The contributing guide (7.3.1) sets no notability or popularity rule. A 2022 macports-dev thread asks "Notability reqiurement for submitted ports?" ([2022-October](https://lists.macports.org/pipermail/macports-dev/2022-October/044794.html)). The part read in the search summary indicated the port was accepted, but the replies were not read in full. The checklist's belief (no bar) is consistent with the guide but is not proven by it.

### 6.8 Linting without macOS

- [macports.org install](https://www.macports.org/install.php): "Running on platforms other than macOS is not the main focus of The MacPorts Project," and "some experimental support does exist for other POSIX-compliant platforms such as *BSD and GNU/Linux." Install "from source or from an git checkout".
- The guide chapter 2: "If you wish to install MacPorts on another platform, first make sure you have a working C compiler installed." It also says "the section about installing Xcode is macOS-specific."
- `golang-1.0.tcl` lists `platforms darwin freebsd linux`, so the PortGroup is written for Linux too.

Not tested: whether `port lint` runs under MacPorts base built on Linux, and whether the golang PortGroup works there. CI runs on macOS only.

---

## 7. MacPorts and cgo

- The Go toolchain gate: `go_toolchain-1.0.tcl` has a table of `min_darwin` per Go series. Relevant rows: `set go_toolchain.min_darwin(1.26) 21 ;# 12 Monterey` and `set go_toolchain.min_darwin(1.27) 21 ;# 12 Monterey (see below)`. Source: [go_toolchain-1.0.tcl](https://github.com/macports/macports-ports/blob/master/_resources/port1.0/group/go_toolchain-1.0.tcl). This means a port declaring `go.toolchain_min 1.26` can only build where the Go 1.26 toolchain is offered (macOS 12 or later, per the table).
- Apple frameworks: `backend/passwords_app.go` in this repo: `#cgo LDFLAGS: -framework Security -framework CoreFoundation`. The cgo SDK and `macosx_deployment_target` handling in MacPorts for such a port: **not established**. Search summaries pointed to older tickets (#68700, #60611, #52036) about legacy-macOS cgo problems; these are from 2019–2024 and were not read in full. They do not establish current behaviour.
- The golang PortGroup docs do not mention cgo or CGO_ENABLED (guide 5.10.4 read; no cgo section found).

Not established: which SDK MacPorts uses on current macOS for a cgo Go port; whether `macosx_deployment_target` needs setting; whether compiler blacklists affect cgo.

---

## 8. Other items the checklist omits

- `homepage`, `license`, `description`, `long_description`, `master_sites`: all in the lint required list. The MacPorts license string for Apache-2.0 was not checked.
- Stable tarball: `golang-1.0` with `github.com` uses `github.tarball_from archive` (per `golang-1.0.tcl`), fetching the GitHub archive for the tag.
- `livecheck`: MacPorts ports use `livecheck.regex` (e.g. devel/goreleaser). Homebrew: `livecheck` block is used when `brew livecheck` cannot identify versions; omit it if a strategy works (Formula Cookbook).
- `head`: Homebrew formulae may have `head "<url>", branch: "main"` (e.g. git-credential-oauth); the Formula Cookbook says `head` is an alternate download activated by `--HEAD`. Whether `head` is required: not stated (the cookbook says the stable version must be tagged).
- Bottles in a tap: [How to Create and Maintain a Tap](https://docs.brew.sh/How-to-Create-and-Maintain-a-Tap): "'bottles' (binary packages) will be built by GitHub Actions" when default workflows are kept; publish with `brew pr-pull`, passing the reviewed commit SHA. The page does not describe `brew test-bot`'s internals; [BrewTestBot](https://docs.brew.sh/BrewTestBot) describes tap test workflows.
- Apple Silicon vs Intel (Homebrew): [Support Tiers](https://docs.brew.sh/Support-Tiers) (as of September 2026): Tier 1 macOS needs Apple Silicon; Golden Gate 27, Tahoe 26 and Sequoia 15 are Tier 1. Intel x86_64 has no Tier 1 versions; "Intel x86_64 systems running macOS, regardless of prefix" are Tier 3.
- Apple Silicon vs Intel (MacPorts): current installers listed as Golden Gate v27, Tahoe v26, Sequoia v15, Sonoma v14 ([install page](https://www.macports.org/install.php)). Buildbot architectures are not stated ([Buildbot](https://guide.macports.org/chunked/development.buildbot.html)).
- Notarisation (Homebrew): see section 3.2; Apple Developer Program fees are mentioned by goreleaser.

---

## Can be done on Linux

- Homebrew: validate formulae syntax and style with `brew style` and `brew audit --strict --online` under the Homebrew Docker image or Linuxbrew (commands are documented; a macOS-specific formula still needs a macOS run to validate its darwin path; see 4.3).
- Homebrew: build and test the Linux side of a source formula via `HOMEBREW_NO_INSTALL_FROM_API=1 brew install --build-from-source` in the container (this is the documented CI local-reproduction approach).
- goreleaser: `goreleaser check` and `goreleaser release --snapshot --clean --skip=publish` run locally (this is used in the repo's AGENTS.md; not reread here). A cask file can be generated locally with `skip_upload: true`; goreleaser docs say the cask file is then written only to the dist directory.
- MacPorts: `go2port get` can generate a skeleton portfile (network needed; not tested). A local ports tree with `portindex` can be set up, but lint needs MacPorts base (experimental on Linux; not tested).
- Go: `go.sum` / module checks and `go build` on Linux for the non-cgo paths (CGO_ENABLED=0 linux builds are already in goreleaser).

## Needs macOS (which arch, if it matters)

- Any darwin cgo build (`CGO_ENABLED=1`, Security/CoreFoundation): needs macOS with Xcode/CLT. Arch: both arm64 and x86_64 darwin binaries are built by goreleaser today. Whether arm64 and x86_64 behave differently for this code: not checked.
- Keychain backend tests on macOS (`/usr/bin/security`, `passwords_app`): darwin only.
- Homebrew bottles: built on macOS runners (BrewTestBot docs); arm64 Tier 1, Intel Tier 3 (as of September 2026).
- `brew test` of a darwin formula and `brew audit` on macOS for macOS-only checks.
- MacPorts `port lint`, `port install`, `port test`, and any portfile build: CI is macOS only (macos-15, macos-26). Lint and build on Linux are untested.
- Gatekeeper / quarantine checks for any cask or unsigned binary: macOS only.

## Needs a maintainer decision

- Homebrew route: custom tap (`homebrew-secret`, to be created by the owner) vs homebrew-core. The numeric thresholds are not met today; the policy notes exceptions at maintainer discretion.
- Formula (source build, in a tap) vs cask (binary, goreleaser-published). The Gatekeeper policy and the signing guidance bear on the cask option; the sources read do not settle the formula option's status for darwin (section 3.4).
- Whether to sign and notarise darwin binaries (Apple Developer Program fee, per goreleaser docs) or to use an xattr workaround for casks.
- Whether the darwin build needs a `CGO_ENABLED=1` build in MacPorts and which SDK/deployment target to target.
- Category for MacPorts: `security` vs `sysutils`.
- Name: `secrets` is taken in MacPorts (`gnome/secrets`). The MacPorts port name for `secret` would be `secret`, which is free as far as the tree shows.
- Maintainers entries for MacPorts and a Homebrew maintainer/owner.
- Whether to set `go.offline_build` to `no` (fetch modules at build time) or `yes` with `go.vendors` (go2port generation).
- Whether to include `git-credential-secret` and `docker-credential-secret` in the formula/port (the goreleaser build already does).
- Whether to proceed given the AI-disclosure rules in homebrew-core, if a PR is intended there.

---

## What could not be established

1. Homebrew: outcome of the September 2026 Gatekeeper disabling (no official post-deadline page found).
2. Homebrew: whether a generic name like `secret` is refused for homebrew-core (no rule found).
3. Homebrew: whether a source formula avoids quarantine issues on macOS (not documented; see 3.4).
4. Homebrew: whether `brew audit`/`brew style`/`brew test` can fully validate a darwin-only code path on Linux (not documented).
5. Homebrew: the exact behaviour of `brew test-bot` for taps and `pr-pull` (the BrewTestBot and tap pages were read only partly).
6. goreleaser: behaviour when the tap repository does not exist (not documented; code not run).
7. goreleaser: version conflict on `brews` deprecation (v2.10 vs v2.10 soft / v2.16) not resolved.
8. goreleaser: key name for `post` install hook (`install_steps` in the cask docs vs `postflight_steps` in the deprecations page); not resolved.
9. MacPorts: go2port's behaviour on Linux and whether it needs network; README lockfile list differs from checklist (go.sum not in README).
10. MacPorts: how `golang-1.0` handles a repo with three `main` packages (the default `build.cmd` is from a search summary only).
11. MacPorts: cgo/SDK/`macosx_deployment_target` handling for a cgo Go port on current macOS.
12. MacPorts: buildbot platform and architecture coverage (guide defers to a list not read).
13. MacPorts: whether `port lint` runs on Linux.
14. MacPorts: notability (no bar in the guide; the 2022 mailing-list thread was not read in full).
15. Several guide.macports.org pages returned 404 with URLs guessed from the guide index (for example `development.submitting.html`, `reference.keywords.html`). The keyword reference for `checksums` and `maintainers` was therefore read only through lint code and example Portfiles, not the guide.
16. Homebrew Acceptable-Formulae, Acceptable-Casks and Package-Acceptance-Policy pages were read through a fetch tool that returns extracted text; quotes should be checked against the pages before publishing.

## When we looked

- 2026-12-24 (date of the session).
- goreleaser latest release at check time: v2.20.7 (GitHub API).
- macports-ports and macports-base: default branch trees as fetched 2026-12-24.
- homebrew-core and homebrew-cask: default branch trees as fetched 2026-12-24.
- Homebrew release posts: 5.0.0 (2025-11-12) and 6.0.0 (2026-06-11).

## Sources

- https://docs.brew.sh/Package-Acceptance-Policy
- https://docs.brew.sh/Acceptable-Formulae
- https://docs.brew.sh/Acceptable-Casks
- https://docs.brew.sh/Cask-Cookbook
- https://docs.brew.sh/Formula-Cookbook
- https://docs.brew.sh/Language-Specific-Formulae
- https://docs.brew.sh/How-to-Create-and-Maintain-a-Tap
- https://docs.brew.sh/BrewTestBot
- https://docs.brew.sh/Homebrew-on-Linux
- https://docs.brew.sh/Support-Tiers
- https://brew.sh/2025/11/12/homebrew-5.0.0
- https://brew.sh/2026/06/11/homebrew-6.0.0/
- https://github.com/Homebrew/homebrew-core/blob/HEAD/CONTRIBUTING.md
- https://github.com/Homebrew/homebrew-core/blob/HEAD/.github/PULL_REQUEST_TEMPLATE.md
- https://github.com/Homebrew/homebrew-core/blob/HEAD/Formula/g/git-credential-oauth.rb
- https://formulae.brew.sh/api/formula/secret.json (404)
- https://formulae.brew.sh/api/cask/secret.json (404)
- https://goreleaser.com/customization/homebrew_casks/
- https://goreleaser.com/customization/homebrew_formulas/
- https://goreleaser.com/deprecations/
- https://github.com/goreleaser/goreleaser/blob/main/internal/pipe/cask/cask.go
- https://guide.macports.org/chunked/reference.portgroup.html
- https://guide.macports.org/chunked/project.contributing.html
- https://guide.macports.org/chunked/development.local-repositories.html
- https://guide.macports.org/chunked/development.practices.html
- https://guide.macports.org/chunked/development.buildbot.html
- https://guide.macports.org/chunked/installing.html
- https://man.macports.org/port-lint.1.html
- https://www.macports.org/install.php
- https://github.com/macports/macports-ports (tree; `_resources/port1.0/group/golang-1.0.tcl`, `go_toolchain-1.0.tcl`, `sysutils/go2port/Portfile`, `devel/goreleaser/Portfile`, `gnome/secrets/Portfile`, `.github/workflows/main.yml`)
- https://github.com/macports/macports-base/blob/master/src/port1.0/portchecksum.tcl
- https://github.com/macports/macports-base/blob/master/src/port1.0/portlint_run.tcl
- https://github.com/amake/go2port
- https://trac.macports.org/ticket/61192 (search summary only)
- https://lists.macports.org/pipermail/macports-dev/2022-October/044794.html (not read in full)
