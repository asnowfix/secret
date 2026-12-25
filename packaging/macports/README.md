# MacPorts port for `secret`

Draft Portfile for `security/secret`, written on Linux (issue #105, umbrella #99).
**Nothing here has been linted, built or installed with MacPorts**, and nothing
has been submitted to MacPorts. The macOS checks are issue #106.

| File | What it is |
|---|---|
| `security/secret/Portfile` | The port, pinned to the `v0.4.1` GitHub archive. |
| `go.vendors.generated.txt` | Output of `go2port` for the 17 modules in `go.mod`. Not used by the Portfile; kept for the offline-build alternative below. |

## Design choices

- **Three binaries.** `golang-1.0` builds with `go build` and expects one binary named
  after the port. The Portfile passes all three main packages (`.`,
  `./cmd/git-credential-secret`, `./cmd/docker-credential-secret`) to one `go build`
  with `-o <existing dir>/`; Go then writes one executable per main package, named
  after its directory. `destroot` installs the three into `${prefix}/bin`.
- **ldflags.** Same as the darwin builds in `.goreleaser.yaml`
  (`-s -w -X github.com/asnowfix/secret/cmd.version=v<version>`). One difference:
  `.goreleaser.yaml` gives `git-credential-secret` only `-s -w`; the Portfile gives all
  three the version string, because one `go build` invocation shares its flags.
- **`go.offline_build no`.** MacPorts defaults to offline builds (`GO111MODULE=off`,
  `GOPROXY=off`), which needs every dependency listed in `go.vendors` and builds in
  GOPATH mode. I chose `no` because:
  1. `security/gopass` and `devel/goreleaser` in macports-ports do the same, so there is
     precedent for exactly this kind of project;
  2. the offline path would build a Go 1.26 module in GOPATH mode, with `/v2` and `/v5`
     import paths and a non-GitHub host (`go.yaml.in/yaml/v3`, which `go2port` maps to
     `github.com/yaml/go-yaml`), and nothing here can test that on Linux or macOS;
  3. the `go2port` checksums for vendored modules cannot be validated without MacPorts
     (research note: reported mismatches in trac #61192, not re-checked).

  The cost: the build needs network access, which MacPorts reviewers may question for a
  new port. If they ask for an offline build, paste the contents of
  `go.vendors.generated.txt` into the Portfile, delete `go.offline_build no`, and rerun
  `port -v checksum` to check the vendored distfiles on a Mac.
- **cgo.** The darwin build needs cgo (`backend/passwords_app.go` links Security and
  CoreFoundation). The PortGroup sets `CC` and friends from MacPorts' compiler
  selection, and `CGO_ENABLED` is not touched (Go enables cgo by default when a C
  compiler is found). Whether the MacPorts SDK and deployment target work for this is
  **unverified**; it is the first thing to look at if #106 fails to link.
- **Go version.** `go.mod` says `go 1.26.0`; the Portfile has `go.toolchain_min 1.26.0`.
  `go_toolchain-1.0.tcl` lists Go 1.26 as needing macOS 12 or later (research note), so
  older macOS versions will not build this port. Unverified on a Mac.
- **Maintainer.** `maintainers` is a placeholder (`example.invalid:REPLACE-ME`) until #107
  decides it. `openmaintainer` is not set for the same reason.
- **Not set:** `notes`, `test` phase, shell completions, `depends_lib`. The binaries are
  self-contained apart from system frameworks.

## Checksums

Computed on Linux from the tarball GitHub serves for the `v0.4.1` tag
(`https://github.com/asnowfix/secret/archive/refs/tags/v0.4.1.tar.gz`, 170788 bytes):

```sh
curl -sSL -o v0.4.1.tar.gz https://github.com/asnowfix/secret/archive/refs/tags/v0.4.1.tar.gz
sha256sum v0.4.1.tar.gz            # 366a94e0763865b06eaa3b25e818f2bb139d93419698e03dbdce34a129feea0c
openssl dgst -rmd160 v0.4.1.tar.gz # a64ef9a370347541f50b9a0b31b7a1dd5016abd5
wc -c < v0.4.1.tar.gz              # 170788
```

Python's `hashlib` on this machine does not list `rmd160` (`'rmd160' in
hashlib.algorithms_available` is `False`), so `openssl dgst -rmd160` was used; the
`openssl` CLI here lists RIPEMD160 under its default provider. A second download gave the same sha256.
`go2port` independently printed the same three values for the main distfile.

## Static checks run on Linux

| Check | Result |
|---|---|
| `tclsh` `info complete` on the Portfile, and a command-by-command split | Balanced, no leftover text (Tcl 8.6.17). This checks syntax only; MacPorts commands are not defined in plain Tcl, so it is not a lint. |
| Checksums recomputed (above) | sha256, rmd160, size match the Portfile. |
| `go2port get github.com/asnowfix/secret v0.4.1` (built with `go install github.com/amake/go2port@latest`) | **Runs on Linux.** It reads `go.mod` from raw.githubusercontent.com, resolves 17 modules to GitHub tarballs, downloads them to checksum, and prints a `go.vendors` block. It did not emit categories, license or description (left empty for the author). Note it takes the version with the `v` prefix (`v0.4.1`). |
| Every `require` in `go.mod` (17) against `go.sum` and against the generated `go.vendors` | All 17 present in both; versions match (`sourcegraph/conc` is a pseudo-version, listed by `go2port` as commit `5f936abd7ae8`). |
| `go build -ldflags "-s -w -X ...cmd.version=v0.4.1" -o <dir>/ . ./cmd/git-credential-secret ./cmd/docker-credential-secret` on the extracted tarball, `GOOS=linux`, `CGO_ENABLED=0`, Go 1.27.5 | Produced `secret`, `git-credential-secret`, `docker-credential-secret`; `secret version` printed `v0.4.1`. This validates the multi-package `-o dir/` approach and the ldflags only, not the darwin/cgo build. |

## Not run (needs MacPorts base or macOS)

`port lint --nitpick`, `port -vt install`, `port test`, the `golang-1.0` variable
expansion (`${worksrcpath}`, `build.args` quoting with `\"`), the darwin cgo link, the
go.toolchain_min behaviour, `port livecheck`, and the offline `go.vendors` variant. The
quoting of `-ldflags \"...\"` is copied from `security/gopass`, not tested.

## Running the #106 checks on a Mac

MacPorts base must be installed. Use a local ports tree so the checks run on the file
in this repository without touching the main tree:

```sh
# 1. Make a local ports tree containing only this port.
mkdir -p ~/ports/security/secret
cp packaging/macports/security/secret/Portfile ~/ports/security/secret/

# 2. Register it, ahead of the rsync source (sudo is needed to edit sources.conf).
#    Add this line ABOVE the "rsync://..." line in ${prefix}/etc/macports/sources.conf:
#        file:///Users/<you>/ports
sudo "$EDITOR" /opt/local/etc/macports/sources.conf

# 3. Index it.
cd ~/ports && portindex

# 4. Lint (the stricter run is the one reviewers see).
port lint --nitpick secret

# 5. Build, install and test in verbose mode, then check the three binaries.
sudo port -vt install secret
secret version              # expect v0.4.1
git-credential-secret --help
docker-credential-secret --help
sudo port uninstall secret
```

Record, for #106: macOS version and arch (arm64 and x86_64 if both are available), the
lint output, whether the cgo link succeeded, and whether `go build` fetched modules
without errors under `go.offline_build no`.
