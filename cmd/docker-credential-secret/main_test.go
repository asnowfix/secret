package main

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/docker/docker-credential-helpers/client"
)

// TestMainVersion runs main in-process with the one action that needs no
// backend and cannot call os.Exit.
func TestMainVersion(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	args, stdout := os.Args, os.Stdout
	t.Cleanup(func() { os.Args, os.Stdout = args, stdout })
	os.Args, os.Stdout = []string{"docker-credential-secret", "version"}, w

	main()
	w.Close()

	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(out), "docker-credential-secret (github.com/asnowfix/secret) ") {
		t.Fatalf("unexpected version output %q", out)
	}
}

// TestBuiltBinary drives the real binary. It only uses requests that fail or
// finish before any secret store is touched: every backend action runs with a
// SECRET_BACKEND that no platform accepts. Round trips against a real store
// are scripts/docker-credential-integration.py's job.
func TestBuiltBinary(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "docker-credential-secret")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	run := func(stdin string, args ...string) (string, int) {
		t.Helper()
		c := exec.Command(binary, args...)
		c.Stdin = strings.NewReader(stdin)
		c.Env = append(os.Environ(), "SECRET_BACKEND=no-such-backend", "WSL_DISTRO_NAME=")
		out, err := c.Output()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return string(out), exit.ExitCode()
		}
		if err != nil {
			t.Fatal(err)
		}
		return string(out), 0
	}

	// On WSL the binary hands every request that needs a backend to its Windows
	// counterpart, whatever WSL_DISTRO_NAME says, so those cases cannot run.
	version, _ := os.ReadFile("/proc/version")
	wsl := strings.Contains(strings.ToLower(string(version)), "microsoft")

	for _, tc := range []struct {
		name  string
		stdin string
		args  []string
		code  int
		want  string
	}{
		{"version", "", []string{"version"}, 0, "docker-credential-secret (github.com/asnowfix/secret) "},
		{"no action", "", nil, 1, "Usage: docker-credential-secret "},
		{"unknown action", "", []string{"nope"}, 1, "docker-credential-secret: unknown action: nope"},
		{"get without URL", "\n", []string{"get"}, 1, "no credentials server URL"},
		{"erase without URL", "", []string{"erase"}, 1, "no credentials server URL"},
		{"store without username", `{"ServerURL":"a.invalid","Secret":"x"}`, []string{"store"}, 1, "no credentials username"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if wsl && len(tc.args) == 1 && (tc.args[0] == "get" || tc.args[0] == "erase" || tc.args[0] == "store") {
				t.Skip("needs a backend: WSL trampolines to Windows")
			}
			out, code := run(tc.stdin, tc.args...)
			if code != tc.code || !strings.HasPrefix(out, tc.want) {
				t.Fatalf("got exit %d, stdout %q; want exit %d, stdout starting %q", code, out, tc.code, tc.want)
			}
		})
	}

	// Backend errors must arrive on stdout, where Docker's own client reads them.
	t.Run("client sees backend error", func(t *testing.T) {
		if wsl {
			t.Skip("needs a backend: WSL trampolines to Windows")
		}
		env := map[string]string{"SECRET_BACKEND": "no-such-backend"}
		_, err := client.List(client.NewShellProgramFuncWithEnv(binary, &env))
		if err == nil || !strings.Contains(err.Error(), "no-such-backend") {
			t.Fatalf("got %v, want an error naming the bad SECRET_BACKEND", err)
		}
	})
}
