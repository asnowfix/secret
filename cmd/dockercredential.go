package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"unicode/utf16"

	"github.com/asnowfix/secret/backend"
	"github.com/docker/docker-credential-helpers/credentials"
)

// This file implements Docker's credential-helper protocol (store/get/erase/
// list/version) on top of the same backend.Backend used by the `secret`
// subcommands. The wire format (actions, JSON shapes, exit codes, errors on
// stdout) comes from upstream's credentials package; only the mapping onto
// backend.Backend lives here. Like the git helper it is deliberately not a
// `secret` subcommand: Docker runs `docker-credential-secret <action>`.
//
// Stdin and stdout are the protocol channel. Nothing here may read stdin or
// write anything to stdout; diagnostics go to stderr.

const (
	dockerCredentialName = "docker-credential-secret"

	// dockerCredentialKeyPrefix namespaces Docker's entries in the shared
	// secret store: the service key is this prefix plus the server URL,
	// verbatim. `list` returns only keys that carry it.
	//
	// It cannot collide with a key the git helper writes for a well-formed
	// remote. That key is host[:port][/path] (gitCredentialServiceKey), and
	// the "::" sits before any slash, so it would have to be part of the
	// host[:port], where two adjacent colons are only legal inside the
	// brackets of an IPv6 literal. One colon would not be enough: a host
	// named "docker-credential" with a port would match.
	dockerCredentialKeyPrefix = "docker-credential::"

	// windowsMaxSecretUnits is CRED_MAX_CREDENTIAL_BLOB_SIZE (5*512 bytes)
	// expressed in the UTF-16 code units backend.CredentialManager stores.
	windowsMaxSecretUnits = 5 * 512 / 2
)

// dockerCredentialHelper adapts a backend.Backend to credentials.Helper.
type dockerCredentialHelper struct {
	backend backend.Backend
	// backendErr is why there is no backend. It is reported by whichever
	// method needs one, so that it reaches Docker on stdout.
	backendErr error
	// maxSecretUnits bounds a stored secret in UTF-16 code units; 0 means no
	// limit.
	maxSecretUnits int
	stderr         io.Writer
}

var _ credentials.Helper = (*dockerCredentialHelper)(nil)

// ServeDockerCredentialHelper is the whole of docker-credential-secret: it
// handles the action in os.Args and, on failure, prints the error to stdout
// and exits 1.
func ServeDockerCredentialHelper() {
	credentials.Name = dockerCredentialName
	credentials.Package = "github.com/asnowfix/secret"
	credentials.Version = resolveVersion()

	serveDockerCredentials(os.Args[1:], selectBackend, os.Stdin, os.Stdout, os.Stderr, os.Exit)
}

// serveDockerCredentials is ServeDockerCredentialHelper with its process-wide
// inputs injected, so that it can run in a test.
func serveDockerCredentials(args []string, selectFn func() (backend.Backend, error), stdin io.Reader, stdout, stderr io.Writer, exit func(int)) {
	h := newDockerCredentialHelper(args, selectFn, runtime.GOOS, stderr)
	handled, err := handleDockerCredentialRequest(h, args, stdin, stdout)
	if !handled {
		credentials.Serve(h)
		return
	}
	if err != nil {
		fmt.Fprintln(stdout, err)
		exit(1)
	}
}

// handleDockerCredentialRequest runs the actions that read a request from stdin
// like credentials.Serve does, but skips a byte order mark that Windows
// PowerShell puts in front of piped text (see skipUTF8BOM). It reports false
// for everything else (list, version, flags, a wrong argument count), which is
// left to credentials.Serve.
func handleDockerCredentialRequest(h credentials.Helper, args []string, stdin io.Reader, stdout io.Writer) (bool, error) {
	if len(args) != 1 {
		return false, nil
	}
	switch args[0] {
	case credentials.ActionStore, credentials.ActionGet, credentials.ActionErase:
		return true, credentials.HandleCommand(h, args[0], skipUTF8BOM(stdin), stdout)
	}
	return false, nil
}

// newDockerCredentialHelper selects the backend for the actions that need one.
//
// It must happen here, before upstream reads stdin, and not lazily inside a
// Helper method: under WSL selectBackend replaces this process with the
// Windows docker-credential-secret.exe, which then needs the request still
// unread on stdin.
func newDockerCredentialHelper(args []string, selectFn func() (backend.Backend, error), goos string, stderr io.Writer) *dockerCredentialHelper {
	h := &dockerCredentialHelper{stderr: stderr}
	if goos == "windows" {
		h.maxSecretUnits = windowsMaxSecretUnits
	}
	if len(args) == 1 {
		switch args[0] {
		case credentials.ActionStore, credentials.ActionGet, credentials.ActionErase, credentials.ActionList:
			h.backend, h.backendErr = selectFn()
		}
	}
	return h
}

// open returns the backend once it is known to be usable. Unlike the git
// helper, an unusable backend is a failure: Docker parses stdout on exit 0.
func (h *dockerCredentialHelper) open() (backend.Backend, error) {
	if h.backendErr != nil {
		return nil, fmt.Errorf("%s: %w", dockerCredentialName, h.backendErr)
	}
	if err := h.backend.IsAvailable(); err != nil {
		return nil, fmt.Errorf("%s: backend unavailable: %w", dockerCredentialName, err)
	}
	return h.backend, nil
}

// Add stores a credential, replacing any existing one for the same server.
func (h *dockerCredentialHelper) Add(c *credentials.Credentials) error {
	// Checked before anything is deleted, so an oversized secret leaves the
	// previous credential in place.
	if n := len(utf16.Encode([]rune(c.Secret))); h.maxSecretUnits > 0 && n > h.maxSecretUnits {
		return fmt.Errorf("%s: the secret for %q is too long: %d characters, but Windows Credential Manager holds at most %d (2560 bytes as UTF-16)",
			dockerCredentialName, c.ServerURL, n, h.maxSecretUnits)
	}
	b, err := h.open()
	if err != nil {
		return err
	}
	key := dockerCredentialKeyPrefix + c.ServerURL
	// Delete first: Add is not an upsert on every backend (the macOS
	// Keychain rejects a duplicate), as in cmd/set.go and the git helper.
	if err := b.Delete(key); err != nil {
		var notFound *backend.ErrNotFound
		if !errors.As(err, &notFound) {
			fmt.Fprintf(h.stderr, "%s: could not remove the existing credential for %q before storing: %v\n", dockerCredentialName, c.ServerURL, err)
		}
	}
	if err := b.Add(key, c.Username, c.Secret); err != nil {
		return fmt.Errorf("%s: failed to store the credential for %q: %w", dockerCredentialName, c.ServerURL, err)
	}
	return nil
}

// Get returns the username and secret stored for serverURL.
//
// On macOS the Keychain backend trims a trailing newline from what it reads,
// so a secret ending in one does not round-trip.
func (h *dockerCredentialHelper) Get(serverURL string) (string, string, error) {
	b, err := h.open()
	if err != nil {
		return "", "", err
	}
	username, secret, err := readDockerCredential(b, dockerCredentialKeyPrefix+serverURL)
	if err != nil {
		return "", "", dockerCredentialError("read", serverURL, err)
	}
	return username, secret, nil
}

// Delete removes the credential stored for serverURL.
func (h *dockerCredentialHelper) Delete(serverURL string) error {
	b, err := h.open()
	if err != nil {
		return err
	}
	if err := b.Delete(dockerCredentialKeyPrefix + serverURL); err != nil {
		return dockerCredentialError("erase", serverURL, err)
	}
	return nil
}

// List maps each server URL Docker stored to its username.
//
// `docker build` calls get for every entry returned here and drops all its
// credentials if one of them fails. So an entry is listed only if get can
// serve it, which means reading the secret too (it is discarded): on macOS a
// username can be readable where the secret is not (issue #44).
func (h *dockerCredentialHelper) List() (map[string]string, error) {
	b, err := h.open()
	if err != nil {
		return nil, err
	}
	services, err := b.List()
	if err != nil {
		return nil, fmt.Errorf("%s: failed to list credentials: %w", dockerCredentialName, err)
	}
	entries := map[string]string{}
	for _, service := range services {
		serverURL, ours := strings.CutPrefix(service, dockerCredentialKeyPrefix)
		if !ours || serverURL == "" {
			continue
		}
		username, _, err := readDockerCredential(b, service)
		if err != nil {
			var notFound *backend.ErrNotFound
			if !errors.As(err, &notFound) {
				fmt.Fprintf(h.stderr, "%s: skipping %q, which cannot be read: %v\n", dockerCredentialName, serverURL, err)
			}
			continue
		}
		entries[serverURL] = username
	}
	return entries, nil
}

func readDockerCredential(b backend.Backend, key string) (username, secret string, err error) {
	if username, err = b.GetUsername(key); err != nil {
		return "", "", err
	}
	if secret, err = b.GetPassword(key); err != nil {
		return "", "", err
	}
	return username, secret, nil
}

// dockerCredentialError turns a backend error into what Docker expects. The
// not-found error must stay unwrapped: Docker compares its text exactly.
func dockerCredentialError(verb, serverURL string, err error) error {
	var notFound *backend.ErrNotFound
	if errors.As(err, &notFound) {
		return credentials.NewErrCredentialsNotFound()
	}
	return fmt.Errorf("%s: failed to %s the credential for %q: %w", dockerCredentialName, verb, serverURL, err)
}
