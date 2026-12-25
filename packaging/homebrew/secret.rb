class Secret < Formula
  desc "CLI for the desktop's built-in secret stores"
  homepage "https://github.com/asnowfix/secret"
  url "https://github.com/asnowfix/secret/archive/refs/tags/v0.4.1.tar.gz"
  sha256 "366a94e0763865b06eaa3b25e818f2bb139d93419698e03dbdce34a129feea0c"
  license "Apache-2.0"
  head "https://github.com/asnowfix/secret.git", branch: "main"

  depends_on "go" => :build

  def install
    # Same version injection as .goreleaser.yaml: the tag, with its "v".
    ldflags = "-X github.com/asnowfix/secret/cmd.version=v#{version}"

    system "go", "build", *std_go_args(ldflags:)
    system "go", "build", *std_go_args(output: bin/"git-credential-secret"), "./cmd/git-credential-secret"
    system "go", "build", *std_go_args(output: bin/"docker-credential-secret", ldflags:),
           "./cmd/docker-credential-secret"
  end

  test do
    # None of these touch a keychain, D-Bus session or the network.
    assert_equal "v#{version}", shell_output("#{bin}/secret version").strip

    assert_match "docker-credential-secret (github.com/asnowfix/secret) v#{version}",
                 shell_output("#{bin}/docker-credential-secret version")

    # An unknown backend name goes through the real command and backend
    # selection, and is rejected before any secret store is opened.
    assert_match "no-such-backend",
                 shell_output("SECRET_BACKEND=no-such-backend #{bin}/secret password brew-test 2>&1", 1)

    # Rejected before any secret store is opened (no server URL on stdin).
    assert_match "no credentials server URL",
                 pipe_output("#{bin}/docker-credential-secret get", "\n", 1)

    # git-credential-secret has no version flag: check it is the right binary
    # by its usage line when called without an operation.
    assert_match "usage: git-credential-secret",
                 shell_output("#{bin}/git-credential-secret 2>&1", 1)
  end
end
