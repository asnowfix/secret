package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/asnowfix/secret/backend"
	"github.com/docker/docker-credential-helpers/client"
	"github.com/docker/docker-credential-helpers/credentials"
)

const notFoundText = "credentials not found in native keychain"

// fakeDockerBackend extends the git helper's in-memory fake with the failures
// this protocol has to distinguish. Like the macOS Keychain, its Add rejects
// a duplicate.
type fakeDockerBackend struct {
	*fakeGitCredentialBackend
	addErr, deleteErr, listErr error
	// unreadable fails GetPassword for these service keys only.
	unreadable map[string]error
}

func newFakeDockerBackend() *fakeDockerBackend {
	return &fakeDockerBackend{fakeGitCredentialBackend: newFakeGitCredentialBackend(), unreadable: map[string]error{}}
}

func (f *fakeDockerBackend) Add(service, account, password string) error {
	if f.addErr != nil {
		return f.addErr
	}
	if _, ok := f.creds[service]; ok {
		return errors.New("duplicate item")
	}
	return f.fakeGitCredentialBackend.Add(service, account, password)
}

func (f *fakeDockerBackend) Delete(service string) error {
	if f.deleteErr != nil {
		return f.deleteErr
	}
	return f.fakeGitCredentialBackend.Delete(service)
}

func (f *fakeDockerBackend) GetPassword(service string) (string, error) {
	if err := f.unreadable[service]; err != nil {
		return "", err
	}
	return f.fakeGitCredentialBackend.GetPassword(service)
}

func (f *fakeDockerBackend) List() ([]string, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.fakeGitCredentialBackend.List()
}

func testDockerHelper(b backend.Backend, goos string) (*dockerCredentialHelper, *bytes.Buffer) {
	stderr := &bytes.Buffer{}
	return newDockerCredentialHelper([]string{"get"}, func() (backend.Backend, error) { return b, nil }, goos, stderr), stderr
}

// dockerCall runs one protocol action the way credentials.Serve does.
func dockerCall(h credentials.Helper, action, stdin string) (string, error) {
	var out bytes.Buffer
	err := credentials.HandleCommand(h, action, strings.NewReader(stdin), &out)
	return out.String(), err
}

func storeRequest(t *testing.T, url, user, secret string) string {
	t.Helper()
	j, err := json.Marshal(credentials.Credentials{ServerURL: url, Username: user, Secret: secret})
	if err != nil {
		t.Fatal(err)
	}
	return string(j)
}

func TestDockerCredentialRoundTrip(t *testing.T) {
	const hub = "https://index.docker.io/v1/"
	b := newFakeDockerBackend()
	h, stderr := testDockerHelper(b, "linux")

	for _, secret := range []string{"first", `sec "ret" $\ é`} {
		out, err := dockerCall(h, "store", storeRequest(t, hub, "<token>", secret))
		if err != nil || out != "" {
			t.Fatalf("store: out %q, err %v", out, err)
		}
	}
	if _, ok := b.creds["docker-credential::"+hub]; !ok || len(b.creds) != 1 {
		t.Fatalf("want exactly the prefixed verbatim URL as key, got %v", b.creds)
	}

	out, err := dockerCall(h, "get", hub+"\n")
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("get: %v in %q", err, out)
	}
	want := map[string]string{"ServerURL": hub, "Username": "<token>", "Secret": `sec "ret" $\ é`}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("get: %s = %q, want %q", k, got[k], v)
		}
	}

	out, err = dockerCall(h, "list", "unused")
	if err != nil || out != `{"https://index.docker.io/v1/":"\u003ctoken\u003e"}`+"\n" {
		t.Fatalf("list: out %q, err %v", out, err)
	}

	if out, err := dockerCall(h, "erase", hub); err != nil || out != "" {
		t.Fatalf("erase: out %q, err %v", out, err)
	}
	for _, action := range []string{"get", "erase"} {
		out, err := dockerCall(h, action, hub)
		if err == nil || err.Error() != notFoundText || out != "" {
			t.Fatalf("%s of a missing entry: out %q, err %v", action, out, err)
		}
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", stderr)
	}
}

func TestDockerCredentialListFiltering(t *testing.T) {
	b := newFakeDockerBackend()
	b.creds["github.com"] = [2]string{"git-user", "git-secret"}
	b.creds["docker-credential::"] = [2]string{"empty", "x"}
	b.creds["docker-credential::ok.invalid"] = [2]string{"alice", "a-secret"}
	b.creds["docker-credential::locked.invalid"] = [2]string{"bob", "b-secret"}
	b.creds["docker-credential::gone.invalid"] = [2]string{"carol", "c-secret"}
	b.unreadable["docker-credential::locked.invalid"] = &backend.ErrUnavailable{Reason: "prompt timed out"}
	b.unreadable["docker-credential::gone.invalid"] = &backend.ErrNotFound{Service: "gone"}
	h, stderr := testDockerHelper(b, "linux")

	out, err := dockerCall(h, "list", "unused")
	if err != nil || out != `{"ok.invalid":"alice"}`+"\n" {
		t.Fatalf("list: out %q, err %v", out, err)
	}
	if s := stderr.String(); !strings.Contains(s, "locked.invalid") || strings.Contains(s, "gone.invalid") || strings.Contains(s, "secret\n") || strings.Contains(s, "b-secret") {
		t.Fatalf("unexpected stderr %q", s)
	}

	// An unreadable username is skipped the same way.
	b.usernameErr = errors.New("cannot parse")
	if out, err := dockerCall(h, "list", "unused"); err != nil || out != "{}\n" {
		t.Fatalf("list: out %q, err %v", out, err)
	}
}

func TestDockerCredentialFailures(t *testing.T) {
	unavailable := &backend.ErrUnavailable{Reason: "keychain is locked"}
	store := storeRequest(t, "r.invalid", "u", "p")
	requests := map[string]string{"store": store, "get": "r.invalid", "erase": "r.invalid", "list": "unused"}

	t.Run("unavailable backend", func(t *testing.T) {
		b := newFakeDockerBackend()
		b.available = unavailable
		h, _ := testDockerHelper(b, "linux")
		for action, stdin := range requests {
			out, err := dockerCall(h, action, stdin)
			if !errors.Is(err, error(unavailable)) || out != "" || !strings.Contains(err.Error(), "backend unavailable: keychain is locked") {
				t.Errorf("%s: out %q, err %v", action, out, err)
			}
		}
	})

	t.Run("backend selection", func(t *testing.T) {
		bad := errors.New("SECRET_BACKEND is wrong")
		for action, stdin := range requests {
			h := newDockerCredentialHelper([]string{action}, func() (backend.Backend, error) { return nil, bad }, "linux", io.Discard)
			if _, err := dockerCall(h, action, stdin); !errors.Is(err, bad) {
				t.Errorf("%s: %v", action, err)
			}
		}
		for _, args := range [][]string{nil, {"version"}, {"get", "extra"}} {
			newDockerCredentialHelper(args, func() (backend.Backend, error) {
				t.Errorf("args %q must not select a backend", args)
				return nil, nil
			}, "linux", io.Discard)
		}
	})

	t.Run("read errors are not not-found", func(t *testing.T) {
		b := newFakeDockerBackend()
		b.creds["docker-credential::r.invalid"] = [2]string{"u", "p"}
		b.unreadable["docker-credential::r.invalid"] = unavailable
		b.deleteErr = unavailable
		h, _ := testDockerHelper(b, "linux")
		for _, action := range []string{"get", "erase"} {
			out, err := dockerCall(h, action, "r.invalid")
			if out != "" || err == nil || err.Error() == notFoundText || !errors.Is(err, error(unavailable)) {
				t.Errorf("%s: out %q, err %v", action, out, err)
			}
		}
	})

	t.Run("list error", func(t *testing.T) {
		b := newFakeDockerBackend()
		b.listErr = &backend.ErrNotSupported{Op: "List"}
		h, _ := testDockerHelper(b, "linux")
		if _, err := dockerCall(h, "list", "unused"); !errors.Is(err, b.listErr) {
			t.Fatal(err)
		}
	})

	t.Run("store", func(t *testing.T) {
		b := newFakeDockerBackend()
		b.deleteErr = unavailable
		b.addErr = errors.New("disk full")
		h, stderr := testDockerHelper(b, "linux")
		if _, err := dockerCall(h, "store", store); !errors.Is(err, b.addErr) {
			t.Fatal(err)
		}
		if !strings.Contains(stderr.String(), "could not remove the existing credential") {
			t.Fatalf("stderr %q", stderr)
		}
	})
}

func TestDockerCredentialWindowsSizeLimit(t *testing.T) {
	b := newFakeDockerBackend()
	h, _ := testDockerHelper(b, "windows")
	fits := strings.Repeat("a", windowsMaxSecretUnits)
	if _, err := dockerCall(h, "store", storeRequest(t, "r.invalid", "u", fits)); err != nil {
		t.Fatal(err)
	}
	// One astral-plane rune is two UTF-16 units, so this is one unit too many.
	long := fits[1:] + "\U0001F511"
	_, err := dockerCall(h, "store", storeRequest(t, "r.invalid", "u", long))
	if err == nil || !strings.Contains(err.Error(), "at most 1280") || strings.Contains(err.Error(), "aaaa") {
		t.Fatalf("got %v", err)
	}
	if b.creds["docker-credential::r.invalid"][1] != fits {
		t.Fatal("the previous credential must survive a refused store")
	}
	other, _ := testDockerHelper(b, "darwin")
	if _, err := dockerCall(other, "store", storeRequest(t, "r.invalid", "u", long)); err != nil {
		t.Fatal(err)
	}
}

// A git remote must never produce a key that list would take for Docker's.
func TestDockerCredentialPrefixDistinctFromGitKeys(t *testing.T) {
	for _, raw := range []string{
		"https://github.com/o/r.git",
		"https://docker-credential/o/r",
		"https://docker-credential:443/o/r",
		"https://docker-credential-secret.invalid",
		"https://localhost:5000",
	} {
		var in gitCredentialInput
		applyGitCredentialURL(&in, raw)
		if key := gitCredentialServiceKey(in); key == "" || strings.HasPrefix(key, dockerCredentialKeyPrefix) {
			t.Errorf("%s gives git key %q", raw, key)
		}
	}
}

const fakeHelperEnv = "SECRET_TEST_DOCKER_HELPER_STATE"

// fileFake persists the fake between the helper processes of one test.
func serveFileFake(path string) {
	b := newFakeDockerBackend()
	if data, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(data, &b.creds); err != nil {
			panic(err)
		}
	}
	credentials.Name = dockerCredentialName
	credentials.Serve(newDockerCredentialHelper(os.Args[1:], func() (backend.Backend, error) { return b, nil }, "linux", os.Stderr))
	data, err := json.Marshal(b.creds)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		panic(err)
	}
}

// TestMain lets this test binary stand in for docker-credential-secret, with
// a file-backed fake store, for TestDockerCredentialContract.
func TestMain(m *testing.M) {
	if path := os.Getenv(fakeHelperEnv); path != "" {
		serveFileFake(path)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// TestDockerCredentialContract uses the client Docker itself uses, so its
// parsing of stdout and exit codes is the oracle.
func TestDockerCredentialContract(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{fakeHelperEnv: t.TempDir() + "/state.json"}
	p := client.NewShellProgramFuncWithEnv(self, &env)

	if _, err := client.Get(p, "r.invalid"); !credentials.IsErrCredentialsNotFound(err) {
		t.Fatalf("get before store: %v", err)
	}
	for _, secret := range []string{"one", "two"} {
		if err := client.Store(p, &credentials.Credentials{ServerURL: "r.invalid", Username: "u", Secret: secret}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := client.Get(p, "r.invalid")
	if err != nil || got.Username != "u" || got.Secret != "two" {
		t.Fatalf("get: %+v, %v", got, err)
	}
	list, err := client.List(p)
	if err != nil || len(list) != 1 || list["r.invalid"] != "u" {
		t.Fatalf("list: %v, %v", list, err)
	}
	if err := client.Erase(p, "r.invalid"); err != nil {
		t.Fatal(err)
	}
	if err := client.Erase(p, "r.invalid"); err == nil || !strings.Contains(err.Error(), notFoundText) {
		t.Fatalf("second erase: %v", err)
	}
}

// TestServeDockerCredentialHelper covers the production entry point with the
// one action that neither needs a backend nor exits.
func TestServeDockerCredentialHelper(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	args, stdout := os.Args, os.Stdout
	t.Cleanup(func() { os.Args, os.Stdout = args, stdout })
	os.Args, os.Stdout = []string{dockerCredentialName, "version"}, w

	ServeDockerCredentialHelper()
	w.Close()

	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if want := dockerCredentialName + " (github.com/asnowfix/secret) " + resolveVersion() + "\n"; string(out) != want {
		t.Fatalf("got %q, want %q", out, want)
	}
}
