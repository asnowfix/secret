package cmd

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/asnowfix/secret/backend"
)

// fakeGitCredentialBackend is a minimal, in-memory backend.Backend used to
// exercise the git credential-helper protocol logic without touching any
// real platform secret store.
type fakeGitCredentialBackend struct {
	available error
	creds     map[string][2]string // service -> [account, password]

	// usernameErr, when set, is what GetUsername returns instead of
	// consulting creds — the way a real backend fails a read for a reason
	// that says nothing about what is stored (re-locked keychain, D-Bus
	// fault, timeout). Deliberately independent of creds so a test can have
	// the read fail while the credential is still very much there.
	usernameErr error

	// passwordErr is usernameErr's counterpart for GetPassword: a username
	// read can succeed while the password read still fails, on the macOS
	// Keychain backend in particular (attribute reads are not ACL-gated,
	// data reads are — issue #44).
	passwordErr error

	// deleteErr, when set, is what Delete returns instead of touching creds,
	// the way a backend refuses with *backend.ErrAmbiguous (#49) having
	// deleted nothing. Delete is still recorded in deleteCalls.
	deleteErr error

	addCalls    []string
	deleteCalls []string
}

func newFakeGitCredentialBackend() *fakeGitCredentialBackend {
	return &fakeGitCredentialBackend{creds: map[string][2]string{}}
}

func (f *fakeGitCredentialBackend) IsAvailable() error { return f.available }

func (f *fakeGitCredentialBackend) GetUsername(service string) (string, error) {
	if f.usernameErr != nil {
		return "", f.usernameErr
	}
	c, ok := f.creds[service]
	if !ok {
		return "", &backend.ErrNotFound{Service: service}
	}
	return c[0], nil
}

func (f *fakeGitCredentialBackend) GetPassword(service string) (string, error) {
	if f.passwordErr != nil {
		return "", f.passwordErr
	}
	c, ok := f.creds[service]
	if !ok {
		return "", &backend.ErrNotFound{Service: service}
	}
	return c[1], nil
}

func (f *fakeGitCredentialBackend) Add(service, account, password string) error {
	f.addCalls = append(f.addCalls, service)
	f.creds[service] = [2]string{account, password}
	return nil
}

func (f *fakeGitCredentialBackend) Delete(service string) error {
	f.deleteCalls = append(f.deleteCalls, service)
	if f.deleteErr != nil {
		return f.deleteErr
	}
	if _, ok := f.creds[service]; !ok {
		return &backend.ErrNotFound{Service: service}
	}
	delete(f.creds, service)
	return nil
}

func (f *fakeGitCredentialBackend) Edit() error { return nil }

func (f *fakeGitCredentialBackend) List() ([]string, error) {
	services := make([]string, 0, len(f.creds))
	for service := range f.creds {
		services = append(services, service)
	}
	return services, nil
}

var _ backend.Backend = (*fakeGitCredentialBackend)(nil)

func TestParseGitCredentialInput(t *testing.T) {
	t.Run("split attributes", func(t *testing.T) {
		in, err := parseGitCredentialInput(strings.NewReader("protocol=https\nhost=github.com\nusername=bob\n\ntrailing garbage after blank line\n"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := gitCredentialInput{protocol: "https", host: "github.com", username: "bob"}
		if in != want {
			t.Fatalf("got %+v, want %+v", in, want)
		}
	})

	t.Run("url attribute", func(t *testing.T) {
		in, err := parseGitCredentialInput(strings.NewReader("url=https://alice@example.com/foo.git\n\n"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := gitCredentialInput{protocol: "https", host: "example.com", path: "foo.git", username: "alice"}
		if in != want {
			t.Fatalf("got %+v, want %+v", in, want)
		}
	})

	t.Run("split attributes after url refine it", func(t *testing.T) {
		in, err := parseGitCredentialInput(strings.NewReader("url=https://example.com/foo.git\nusername=carol\n\n"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if in.username != "carol" {
			t.Fatalf("got username %q, want %q", in.username, "carol")
		}
	})

	t.Run("malformed line is ignored, not an error", func(t *testing.T) {
		in, err := parseGitCredentialInput(strings.NewReader("host=example.com\nnotakeyvaluepair\n\n"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if in.host != "example.com" {
			t.Fatalf("got host %q, want %q", in.host, "example.com")
		}
	})

	t.Run("no blank line, terminated by EOF", func(t *testing.T) {
		in, err := parseGitCredentialInput(strings.NewReader("host=example.com"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if in.host != "example.com" {
			t.Fatalf("got host %q, want %q", in.host, "example.com")
		}
	})
}

func TestGitCredentialServiceKey(t *testing.T) {
	cases := []struct {
		name string
		in   gitCredentialInput
		want string
	}{
		{"empty host yields empty key", gitCredentialInput{}, ""},
		{"host only, interop with plain secret set", gitCredentialInput{protocol: "https", host: "github.com"}, "github.com"},
		{"host plus path when git sent one (useHttpPath)", gitCredentialInput{host: "example.com", path: "foo/bar.git"}, "example.com/foo/bar.git"},
		{"leading slash in path is not duplicated", gitCredentialInput{host: "example.com", path: "/foo.git"}, "example.com/foo.git"},
		{"protocol never participates", gitCredentialInput{protocol: "ssh", host: "example.com"}, "example.com"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := gitCredentialServiceKey(c.in); got != c.want {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestRunGitCredentialHelper_Get(t *testing.T) {
	t.Run("unknown host: exit 0, nothing written", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		var stdout, stderr bytes.Buffer
		code := runGitCredentialHelper(b, "get", strings.NewReader("protocol=https\nhost=unknown.example\n\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("got exit code %d, want 0", code)
		}
		if stdout.Len() != 0 {
			t.Fatalf("got stdout %q, want empty", stdout.String())
		}
	})

	t.Run("known host: username and password written", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["github.com"] = [2]string{"bob", "s3cr3t"}
		var stdout, stderr bytes.Buffer
		code := runGitCredentialHelper(b, "get", strings.NewReader("protocol=https\nhost=github.com\n\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("got exit code %d, want 0", code)
		}
		got := stdout.String()
		if !strings.Contains(got, "username=bob\n") || !strings.Contains(got, "password=s3cr3t\n") {
			t.Fatalf("got stdout %q, want it to contain username=bob and password=s3cr3t", got)
		}
	})

	t.Run("username narrows the match: mismatch yields nothing", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["github.com"] = [2]string{"bob", "s3cr3t"}
		var stdout, stderr bytes.Buffer
		code := runGitCredentialHelper(b, "get", strings.NewReader("protocol=https\nhost=github.com\nusername=alice\n\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("got exit code %d, want 0", code)
		}
		if stdout.Len() != 0 {
			t.Fatalf("got stdout %q, want empty (username did not match)", stdout.String())
		}
	})

	t.Run("username narrows the match: match yields the credential", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["github.com"] = [2]string{"bob", "s3cr3t"}
		var stdout, stderr bytes.Buffer
		code := runGitCredentialHelper(b, "get", strings.NewReader("protocol=https\nhost=github.com\nusername=bob\n\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("got exit code %d, want 0", code)
		}
		if !strings.Contains(stdout.String(), "password=s3cr3t\n") {
			t.Fatalf("got stdout %q, want it to contain password=s3cr3t", stdout.String())
		}
	})

	t.Run("interop: a credential stored by plain 'secret set' is found by git get", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		// Simulates `secret set github.com bob s3cr3t`.
		if err := b.Add("github.com", "bob", "s3cr3t"); err != nil {
			t.Fatalf("Add: %v", err)
		}
		var stdout, stderr bytes.Buffer
		code := runGitCredentialHelper(b, "get", strings.NewReader("protocol=https\nhost=github.com\n\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("got exit code %d, want 0", code)
		}
		if !strings.Contains(stdout.String(), "username=bob\n") || !strings.Contains(stdout.String(), "password=s3cr3t\n") {
			t.Fatalf("got stdout %q, want the manually-stored credential", stdout.String())
		}
	})

	t.Run("unavailable backend: exit 0, nothing on stdout", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.available = &backend.ErrUnavailable{Reason: "keychain locked"}
		var stdout, stderr bytes.Buffer
		code := runGitCredentialHelper(b, "get", strings.NewReader("protocol=https\nhost=github.com\n\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("got exit code %d, want 0", code)
		}
		if stdout.Len() != 0 {
			t.Fatalf("got stdout %q, want empty", stdout.String())
		}
	})

	// #68 review finding: before this, a lookup failure other than a plain
	// miss (chiefly *backend.ErrUnavailable — after #67, up to
	// humanResponseTimeout per call on macOS Keychain) was swallowed
	// exactly like a miss, so `git push` behind an unanswered keychain
	// prompt would hang for minutes and then fail with zero output tying
	// the delay to the keychain.
	t.Run("username read failure other than not-found is reported on stderr", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.usernameErr = &backend.ErrUnavailable{Reason: "keychain locked"}
		var stdout, stderr bytes.Buffer
		code := runGitCredentialHelper(b, "get", strings.NewReader("protocol=https\nhost=github.com\n\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("got exit code %d, want 0", code)
		}
		if stdout.Len() != 0 {
			t.Fatalf("got stdout %q, want empty", stdout.String())
		}
		if !strings.Contains(stderr.String(), "keychain locked") {
			t.Fatalf("got stderr %q, want it to report the lookup failure", stderr.String())
		}
	})

	t.Run("password read failure other than not-found is reported on stderr", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["github.com"] = [2]string{"bob", "s3cr3t"}
		b.passwordErr = &backend.ErrUnavailable{Reason: "keychain locked"}
		var stdout, stderr bytes.Buffer
		code := runGitCredentialHelper(b, "get", strings.NewReader("protocol=https\nhost=github.com\n\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("got exit code %d, want 0", code)
		}
		if stdout.Len() != 0 {
			t.Fatalf("got stdout %q, want empty", stdout.String())
		}
		if !strings.Contains(stderr.String(), "keychain locked") {
			t.Fatalf("got stderr %q, want it to report the lookup failure", stderr.String())
		}
	})

	t.Run("a plain not-found username read stays silent on stderr", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		var stdout, stderr bytes.Buffer
		code := runGitCredentialHelper(b, "get", strings.NewReader("protocol=https\nhost=github.com\n\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("got exit code %d, want 0", code)
		}
		if stderr.Len() != 0 {
			t.Fatalf("got stderr %q, want empty: a not-found read is a normal outcome", stderr.String())
		}
	})

	t.Run("password never appears on stderr", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["github.com"] = [2]string{"bob", "s3cr3t-marker"}
		var stdout, stderr bytes.Buffer
		runGitCredentialHelper(b, "get", strings.NewReader("protocol=https\nhost=github.com\n\n"), &stdout, &stderr)
		if strings.Contains(stderr.String(), "s3cr3t-marker") {
			t.Fatalf("password leaked onto stderr: %q", stderr.String())
		}
	})
}

func TestRunGitCredentialHelper_Store(t *testing.T) {
	t.Run("with a username: stored under user@host, no bare entry created (#84)", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		var stdout, stderr bytes.Buffer
		code := runGitCredentialHelper(b, "store", strings.NewReader("protocol=https\nhost=github.com\nusername=bob\npassword=s3cr3t\n\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("got exit code %d, want 0", code)
		}
		got, ok := b.creds["bob@github.com"]
		if !ok {
			t.Fatal("credential was not stored under the user@host key")
		}
		if got[0] != "bob" || got[1] != "s3cr3t" {
			t.Fatalf("got %+v, want [bob s3cr3t]", got)
		}
		if _, ok := b.creds["github.com"]; ok {
			t.Fatal("a bare-host entry was created: store must never create one")
		}
	})

	t.Run("with a username and a path: user@host/path key", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		var stdout, stderr bytes.Buffer
		runGitCredentialHelper(b, "store", strings.NewReader("protocol=https\nhost=github.com\npath=org/repo.git\nusername=bob\npassword=s3cr3t\n\n"), &stdout, &stderr)
		if _, ok := b.creds["bob@github.com/org/repo.git"]; !ok {
			t.Fatalf("got keys %v, want bob@github.com/org/repo.git", b.creds)
		}
	})

	t.Run("no username: bare-host key, as before", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		var stdout, stderr bytes.Buffer
		runGitCredentialHelper(b, "store", strings.NewReader("protocol=https\nhost=github.com\npassword=s3cr3t\n\n"), &stdout, &stderr)
		if got, ok := b.creds["github.com"]; !ok || got != [2]string{"", "s3cr3t"} {
			t.Fatalf("got %+v (present %t), want [ s3cr3t] under github.com", got, ok)
		}
	})

	t.Run("two usernames on one host coexist (#84)", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		var stdout, stderr bytes.Buffer
		runGitCredentialHelper(b, "store", strings.NewReader("protocol=https\nhost=github.com\nusername=alice\npassword=alice-pw\n\n"), &stdout, &stderr)
		runGitCredentialHelper(b, "store", strings.NewReader("protocol=https\nhost=github.com\nusername=bob\npassword=bob-pw\n\n"), &stdout, &stderr)
		if b.creds["alice@github.com"] != [2]string{"alice", "alice-pw"} || b.creds["bob@github.com"] != [2]string{"bob", "bob-pw"} {
			t.Fatalf("got %+v, want both accounts stored side by side", b.creds)
		}
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr %q", stderr.String())
		}
	})

	// Bare-entry update rule (#84): refresh an existing bare entry only when
	// its stored username equals the incoming one.
	t.Run("bare entry for the same username is updated too", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["github.com"] = [2]string{"bob", "old-pw"}
		var stdout, stderr bytes.Buffer
		runGitCredentialHelper(b, "store", strings.NewReader("protocol=https\nhost=github.com\nusername=bob\npassword=new-pw\n\n"), &stdout, &stderr)
		if b.creds["github.com"] != [2]string{"bob", "new-pw"} || b.creds["bob@github.com"] != [2]string{"bob", "new-pw"} {
			t.Fatalf("got %+v, want both entries at new-pw", b.creds)
		}
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr %q", stderr.String())
		}
	})

	t.Run("bare entry for a different username is untouched", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["github.com"] = [2]string{"alice", "alice-token"}
		var stdout, stderr bytes.Buffer
		runGitCredentialHelper(b, "store", strings.NewReader("protocol=https\nhost=github.com\nusername=bob\npassword=bob-pw\n\n"), &stdout, &stderr)
		if b.creds["github.com"] != [2]string{"alice", "alice-token"} {
			t.Fatalf("alice's bare entry changed: %+v", b.creds["github.com"])
		}
		if b.creds["bob@github.com"] != [2]string{"bob", "bob-pw"} {
			t.Fatalf("bob@github.com not stored: %+v", b.creds)
		}
		for _, k := range b.deleteCalls {
			if k == "github.com" {
				t.Fatalf("the bare key was deleted: %v", b.deleteCalls)
			}
		}
	})

	t.Run("bare entry with no stored username is untouched", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["github.com"] = [2]string{"", "anon-token"}
		var stdout, stderr bytes.Buffer
		runGitCredentialHelper(b, "store", strings.NewReader("protocol=https\nhost=github.com\nusername=bob\npassword=bob-pw\n\n"), &stdout, &stderr)
		if b.creds["github.com"] != [2]string{"", "anon-token"} {
			t.Fatalf("bare entry changed: %+v", b.creds["github.com"])
		}
		if b.creds["bob@github.com"] != [2]string{"bob", "bob-pw"} {
			t.Fatalf("bob@github.com not stored: %+v", b.creds)
		}
	})

	t.Run("unreadable bare entry is left alone and reported", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["github.com"] = [2]string{"bob", "old-pw"}
		fb := &failingBareReadBackend{fakeGitCredentialBackend: b, bare: "github.com"}
		var stdout, stderr bytes.Buffer
		runGitCredentialHelper(fb, "store", strings.NewReader("protocol=https\nhost=github.com\nusername=bob\npassword=new-pw\n\n"), &stdout, &stderr)
		if b.creds["github.com"] != [2]string{"bob", "old-pw"} {
			t.Fatalf("bare entry changed after an unreadable read: %+v", b.creds["github.com"])
		}
		if !strings.Contains(stderr.String(), "leaving it as is") {
			t.Fatalf("got stderr %q, want a report", stderr.String())
		}
	})

	// #47: the non-interactive counterpart of secret set's [y/N] prompt.
	// Every refusal must leave alice intact with nothing deleted or added.
	//
	// Since #84 the bare-host key is guarded when git sent no username, and the
	// user@host key is guarded against an item whose account is not the
	// username it is keyed on (hand-made by `secret set`).
	refusals := []struct {
		name        string
		key         string // where alice's credential sits
		input       string
		usernameErr error
		wantStderr  string
	}{
		{name: "incoming username empty", key: "github.com", input: "password=bob-pw\n", wantStderr: "different username"},
		{name: "indeterminate read, bare key", key: "github.com", input: "password=bob-pw\n", usernameErr: &backend.ErrUnavailable{Reason: "keychain locked"}, wantStderr: "could not determine"},
		{name: "opaque read failure, bare key", key: "github.com", input: "password=bob-pw\n", usernameErr: errors.New("timed out"), wantStderr: "could not determine"},
		{name: "user key holds another account", key: "bob@github.com", input: "username=bob\npassword=bob-pw\n", wantStderr: "different username"},
		{name: "indeterminate read, user key", key: "alice@github.com", input: "username=alice\npassword=bob-pw\n", usernameErr: &backend.ErrUnavailable{Reason: "keychain locked"}, wantStderr: "could not determine"},
		{name: "opaque read failure, user key", key: "alice@github.com", input: "username=alice\npassword=bob-pw\n", usernameErr: errors.New("timed out"), wantStderr: "could not determine"},
	}
	for _, r := range refusals {
		t.Run("refused: "+r.name+", alice intact", func(t *testing.T) {
			b := newFakeGitCredentialBackend()
			b.creds[r.key] = [2]string{"alice", "alice-token"}
			b.usernameErr = r.usernameErr
			var stdout, stderr bytes.Buffer
			code := runGitCredentialHelper(b, "store", strings.NewReader("protocol=https\nhost=github.com\n"+r.input+"\n"), &stdout, &stderr)
			if code != 0 {
				t.Fatalf("got exit code %d, want 0", code)
			}
			if got := b.creds[r.key]; got != [2]string{"alice", "alice-token"} {
				t.Fatalf("alice's credential changed: %+v", got)
			}
			if len(b.deleteCalls) != 0 || len(b.addCalls) != 0 {
				t.Fatalf("nothing may be deleted or added: delete %v, add %v", b.deleteCalls, b.addCalls)
			}
			if !strings.Contains(stderr.String(), r.wantStderr) || !strings.Contains(stderr.String(), "secret delete "+r.key) {
				t.Fatalf("got stderr %q, want cause %q then the remedy", stderr.String(), r.wantStderr)
			}
			if strings.Contains(stderr.String(), "alice-token") || strings.Contains(stderr.String(), "bob-pw") {
				t.Fatalf("password leaked onto stderr: %q", stderr.String())
			}
		})
	}

	// Deviation from #47's wording, accepted in review: two empty usernames
	// are an exact match on the only identity the store holds.
	t.Run("both usernames empty updates the password", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["github.com"] = [2]string{"", "anon-token"}
		var stdout, stderr bytes.Buffer
		runGitCredentialHelper(b, "store", strings.NewReader("protocol=https\nhost=github.com\npassword=new-pw\n\n"), &stdout, &stderr)
		if got := b.creds["github.com"]; got != [2]string{"", "new-pw"} {
			t.Fatalf("got %+v, want [ new-pw]", got)
		}
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr %q", stderr.String())
		}
	})

	t.Run("not-found read proceeds and adds", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.usernameErr = &backend.ErrNotFound{Service: "github.com"}
		var stdout, stderr bytes.Buffer
		runGitCredentialHelper(b, "store", strings.NewReader("protocol=https\nhost=github.com\nusername=bob\npassword=bob-pw\n\n"), &stdout, &stderr)
		if got := b.creds["bob@github.com"]; got != [2]string{"bob", "bob-pw"} {
			t.Fatalf("got %+v, want [bob bob-pw]", got)
		}
		if len(b.addCalls) != 1 {
			t.Fatalf("want exactly one Add, got %v", b.addCalls)
		}
		if stderr.Len() != 0 {
			t.Fatalf("got stderr %q, want empty: a not-found read is a normal outcome", stderr.String())
		}
	})

	t.Run("ambiguous delete refuses and does not add", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["github.com"] = [2]string{"", "old-pw"}
		b.deleteErr = &backend.ErrAmbiguous{Service: "github.com", Count: 2}
		var stdout, stderr bytes.Buffer
		runGitCredentialHelper(b, "store", strings.NewReader("protocol=https\nhost=github.com\npassword=new-pw\n\n"), &stdout, &stderr)
		if len(b.addCalls) != 0 {
			t.Fatalf("Add must not run after an ambiguous delete: %v", b.addCalls)
		}
		if got := b.creds["github.com"]; got != [2]string{"", "old-pw"} {
			t.Fatalf("credential changed: %+v", got)
		}
		if !strings.Contains(stderr.String(), "2 items") || !strings.Contains(stderr.String(), "native tool") {
			t.Fatalf("got stderr %q, want cause then remedy", stderr.String())
		}
	})

	t.Run("no password: nothing is stored", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		var stdout, stderr bytes.Buffer
		runGitCredentialHelper(b, "store", strings.NewReader("protocol=https\nhost=github.com\nusername=bob\n\n"), &stdout, &stderr)
		if len(b.addCalls) != 0 {
			t.Fatalf("Add was called with no password present: %v", b.addCalls)
		}
	})

	t.Run("password never appears on stderr, even on a partial failure", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		var stdout, stderr bytes.Buffer
		runGitCredentialHelper(b, "store", strings.NewReader("protocol=https\nhost=github.com\nusername=bob\npassword=s3cr3t-marker\n\n"), &stdout, &stderr)
		if strings.Contains(stderr.String(), "s3cr3t-marker") {
			t.Fatalf("password leaked onto stderr: %q", stderr.String())
		}
	})
}

func TestRunGitCredentialHelper_Erase(t *testing.T) {
	t.Run("removes a stored credential", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["github.com"] = [2]string{"bob", "s3cr3t"}
		var stdout, stderr bytes.Buffer
		code := runGitCredentialHelper(b, "erase", strings.NewReader("protocol=https\nhost=github.com\n\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("got exit code %d, want 0", code)
		}
		if _, ok := b.creds["github.com"]; ok {
			t.Fatal("credential was not erased")
		}
	})

	t.Run("erasing an already-absent credential is not an error", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		var stdout, stderr bytes.Buffer
		code := runGitCredentialHelper(b, "erase", strings.NewReader("protocol=https\nhost=github.com\n\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("got exit code %d, want 0", code)
		}
	})

	t.Run("username mismatch leaves the stored credential alone", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["alice@github.com"] = [2]string{"bob", "s3cr3t"}
		var stdout, stderr bytes.Buffer
		runGitCredentialHelper(b, "erase", strings.NewReader("protocol=https\nhost=github.com\nusername=alice\n\n"), &stdout, &stderr)
		if _, ok := b.creds["alice@github.com"]; !ok {
			t.Fatal("credential for a different username was erased")
		}
	})

	// The regression this file exists to prevent (#42): an erase naming bob
	// must not destroy alice's credential just because the stored username
	// could not be read. Delete must not even be attempted.
	t.Run("indeterminate username read refuses the erase", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["bob@github.com"] = [2]string{"alice", "alice-token"}
		b.usernameErr = &backend.ErrUnavailable{Reason: "keychain locked"}
		var stdout, stderr bytes.Buffer
		code := runGitCredentialHelper(b, "erase", strings.NewReader("protocol=https\nhost=github.com\nusername=bob\n\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("got exit code %d, want 0", code)
		}
		if got, ok := b.creds["bob@github.com"]; !ok || got[0] != "alice" {
			t.Fatalf("erasing bob destroyed alice's credential on an indeterminate read: got %+v (present: %t)", got, ok)
		}
		if len(b.deleteCalls) != 0 {
			t.Fatalf("Delete was called on an indeterminate username read: %v", b.deleteCalls)
		}
		if !strings.Contains(stderr.String(), "refusing to erase") {
			t.Fatalf("got stderr %q, want it to say why the erase was refused", stderr.String())
		}
		// The remedy is load-bearing, not decoration: refusing leaves git
		// retrying against a credential it knows is bad, and this line is
		// the only thing telling the user how to get out of that.
		if !strings.Contains(stderr.String(), "secret delete bob@github.com") {
			t.Fatalf("got stderr %q, want it to name the manual remedy for the service it refused", stderr.String())
		}
		if strings.Contains(stderr.String(), "alice-token") {
			t.Fatalf("password leaked onto stderr: %q", stderr.String())
		}
	})

	// The refusal is scoped to requests that named a username: with none,
	// git is asking for whatever is stored under the service, so there is no
	// username to be wrong about and a failed read changes nothing.
	t.Run("indeterminate username read still erases when no username was supplied", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["github.com"] = [2]string{"alice", "alice-token"}
		b.usernameErr = &backend.ErrUnavailable{Reason: "keychain locked"}
		var stdout, stderr bytes.Buffer
		runGitCredentialHelper(b, "erase", strings.NewReader("protocol=https\nhost=github.com\n\n"), &stdout, &stderr)
		if _, ok := b.creds["github.com"]; ok {
			t.Fatal("credential was not erased: a read failure must not gate an erase that named no username")
		}
	})

	// A definitive "nothing stored" is an answer, not a failure: the erase
	// proceeds, so a backend whose GetUsername and Delete disagree about
	// what is stored still gets its credential cleared.
	t.Run("not-found username read still erases", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["bob@github.com"] = [2]string{"bob", "s3cr3t"}
		b.usernameErr = &backend.ErrNotFound{Service: "github.com"}
		var stdout, stderr bytes.Buffer
		runGitCredentialHelper(b, "erase", strings.NewReader("protocol=https\nhost=github.com\nusername=bob\n\n"), &stdout, &stderr)
		if _, ok := b.creds["bob@github.com"]; ok {
			t.Fatal("credential was not erased after a definitive not-found username read")
		}
		if stderr.Len() != 0 {
			t.Fatalf("got stderr %q, want empty: a not-found read is a normal outcome", stderr.String())
		}
	})

	// #48: a credential that exists but carries no username (wincred's
	// CredReadW succeeding with a NULL UserName) must read as "username is
	// the empty string, read succeeded", never as *ErrNotFound. Modeled here
	// with the fake backend's GetUsername returning ("", nil) — exactly what
	// backend.CredentialManager.GetUsername now returns for that case — to
	// prove an erase naming a real username still leaves such a credential
	// alone rather than treating the NULL username as "nothing stored, safe
	// to delete".
	t.Run("credential with no stored username (NULL UserName, #48) is left alone on a named erase", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["bob@github.com"] = [2]string{"", "no-username-token"}
		var stdout, stderr bytes.Buffer
		runGitCredentialHelper(b, "erase", strings.NewReader("protocol=https\nhost=github.com\nusername=bob\n\n"), &stdout, &stderr)
		if _, ok := b.creds["bob@github.com"]; !ok {
			t.Fatal("credential with no stored username was erased for a request naming a different username")
		}
		if len(b.deleteCalls) != 0 {
			t.Fatalf("Delete was called for a username that does not match the (empty) stored one: %v", b.deleteCalls)
		}
	})

	t.Run("ambiguous delete refuses with cause then remedy", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["bob@github.com"] = [2]string{"bob", "s3cr3t"}
		b.deleteErr = &backend.ErrAmbiguous{Service: "bob@github.com", Count: 2}
		var stdout, stderr bytes.Buffer
		code := runGitCredentialHelper(b, "erase", strings.NewReader("protocol=https\nhost=github.com\nusername=bob\n\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("got exit code %d, want 0", code)
		}
		if _, ok := b.creds["bob@github.com"]; !ok {
			t.Fatal("credential was erased despite an ambiguous delete")
		}
		if !strings.Contains(stderr.String(), "2 items") || !strings.Contains(stderr.String(), "refusing to erase") || !strings.Contains(stderr.String(), "native tool") {
			t.Fatalf("got stderr %q, want cause then remedy", stderr.String())
		}
	})

	t.Run("ambiguous delete refuses even when the request named no username", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["github.com"] = [2]string{"bob", "s3cr3t"}
		b.deleteErr = &backend.ErrAmbiguous{Service: "github.com", Count: 2}
		var stdout, stderr bytes.Buffer
		runGitCredentialHelper(b, "erase", strings.NewReader("protocol=https\nhost=github.com\n\n"), &stdout, &stderr)
		if _, ok := b.creds["github.com"]; !ok {
			t.Fatal("credential was erased despite an ambiguous delete")
		}
		if !strings.Contains(stderr.String(), "refusing to erase") || !strings.Contains(stderr.String(), "native tool") {
			t.Fatalf("got stderr %q, want cause then remedy", stderr.String())
		}
	})
}

func TestClassifyStoreTarget(t *testing.T) {
	tests := []struct {
		name              string
		incoming, current string
		err               error
		proceed           bool
		wantRefusal       bool // an indeterminate read; a username mismatch refuses with a nil error
	}{
		{name: "same username", incoming: "bob", current: "bob", proceed: true},
		{name: "different username", incoming: "bob", current: "alice"},
		{name: "incoming empty, stored named", incoming: "", current: "alice"},
		{name: "incoming named, stored empty (#48)", incoming: "bob", current: ""},
		{name: "both empty", incoming: "", current: "", proceed: true},
		{name: "definitively nothing stored", incoming: "bob", err: &backend.ErrNotFound{Service: "github.com"}, proceed: true},
		{name: "wrapped not-found", incoming: "bob", err: fmt.Errorf("reading: %w", &backend.ErrNotFound{Service: "github.com"}), proceed: true},
		{name: "backend unavailable", incoming: "bob", err: &backend.ErrUnavailable{Reason: "keychain locked"}, wantRefusal: true},
		{name: "ambiguous read", incoming: "bob", err: &backend.ErrAmbiguous{Service: "github.com", Count: 2}, wantRefusal: true},
		{name: "opaque failure", incoming: "bob", err: errors.New("timed out"), wantRefusal: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proceed, refusal := classifyStoreTarget(tt.incoming, tt.current, tt.err)
			if proceed != tt.proceed {
				t.Errorf("got proceed %t, want %t", proceed, tt.proceed)
			}
			if proceed && refusal != nil {
				t.Errorf("proceeding with a refusal %v", refusal)
			}
			if (refusal != nil) != tt.wantRefusal {
				t.Errorf("got refusal %v, want refusal: %t", refusal, tt.wantRefusal)
			}
		})
	}
}

func TestClassifyEraseTarget(t *testing.T) {
	tests := []struct {
		name              string
		want, current     string
		err               error
		proceed           bool
		wantIndeterminate bool
	}{
		{name: "read succeeded, username matches", want: "bob", current: "bob", proceed: true},
		{name: "read succeeded, username differs", want: "bob", current: "alice"},
		// #48: a read that succeeds with an empty stored username (wincred's
		// NULL UserName case) must be treated like any other mismatch, not
		// like ErrNotFound — err is nil here, so this exercises the
		// "read succeeded" branch, not the ErrNotFound branch below.
		{name: "read succeeded, no username stored (NULL UserName, #48)", want: "bob", current: ""},
		{name: "definitively nothing stored", want: "bob", err: &backend.ErrNotFound{Service: "github.com"}, proceed: true},
		{name: "backend unavailable", want: "bob", err: &backend.ErrUnavailable{Reason: "keychain locked"}, wantIndeterminate: true},
		{name: "wrapped unavailable", want: "bob", err: fmt.Errorf("reading username: %w", &backend.ErrUnavailable{Reason: "keychain locked"}), wantIndeterminate: true},
		{name: "opaque failure", want: "bob", err: errors.New("timed out talking to the secret store"), wantIndeterminate: true},
		{name: "wrapped not-found is still definitive", want: "bob", err: fmt.Errorf("reading username: %w", &backend.ErrNotFound{Service: "github.com"}), proceed: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proceed, indeterminate := classifyEraseTarget(tt.want, tt.current, tt.err)
			if proceed != tt.proceed {
				t.Errorf("got proceed %t, want %t", proceed, tt.proceed)
			}
			if (indeterminate != nil) != tt.wantIndeterminate {
				t.Errorf("got indeterminate %v, want indeterminate: %t", indeterminate, tt.wantIndeterminate)
			}
			if indeterminate != nil && proceed {
				t.Error("an indeterminate read must never authorise the delete")
			}
		})
	}
}

func TestRunGitCredentialHelper_UnknownOperation(t *testing.T) {
	b := newFakeGitCredentialBackend()
	var stdout, stderr bytes.Buffer
	code := runGitCredentialHelper(b, "capability", strings.NewReader("protocol=https\nhost=github.com\n\n"), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("got exit code %d, want 0", code)
	}
	if stdout.Len() != 0 {
		t.Fatalf("got stdout %q, want empty", stdout.String())
	}
}

// TestFakeBackendSatisfiesErrNotFoundContract guards against the fake
// backend's Delete/GetUsername/GetPassword drifting from the real
// backends' contract of returning *backend.ErrNotFound (not just any
// error) when nothing is stored, since gitCredentialStore and
// gitCredentialErase distinguish "genuinely absent" from "some other
// failure" via errors.As on that exact type.
func TestFakeBackendSatisfiesErrNotFoundContract(t *testing.T) {
	b := newFakeGitCredentialBackend()
	_, err := b.GetPassword("nope")
	var notFound *backend.ErrNotFound
	if !errors.As(err, &notFound) {
		t.Fatalf("got %v, want *backend.ErrNotFound", err)
	}
}

// failingBareReadBackend makes GetUsername fail indeterminately for one key
// only, to model an unreadable bare-host entry next to a readable user@host
// one.
type failingBareReadBackend struct {
	*fakeGitCredentialBackend
	bare string
}

func (f *failingBareReadBackend) GetUsername(service string) (string, error) {
	if service == f.bare {
		return "", &backend.ErrUnavailable{Reason: "keychain locked"}
	}
	return f.fakeGitCredentialBackend.GetUsername(service)
}

func TestGitCredentialUserKey(t *testing.T) {
	cases := []struct {
		name string
		in   gitCredentialInput
		want string
	}{
		{"username and host", gitCredentialInput{host: "github.com", username: "alice"}, "alice@github.com"},
		{"with path", gitCredentialInput{host: "github.com", path: "/org/repo.git", username: "alice"}, "alice@github.com/org/repo.git"},
		{"with port", gitCredentialInput{host: "git.example:8443", username: "alice"}, "alice@git.example:8443"},
		{"username that is an email", gitCredentialInput{host: "github.com", username: "a@b.org"}, "a@b.org@github.com"},
		{"no username", gitCredentialInput{host: "github.com"}, ""},
		{"no host", gitCredentialInput{username: "alice"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := gitCredentialUserKey(c.in); got != c.want {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestRunGitCredentialHelper_GetUserKeyed(t *testing.T) {
	get := func(b backend.Backend, input string) (string, string) {
		var stdout, stderr bytes.Buffer
		runGitCredentialHelper(b, "get", strings.NewReader(input), &stdout, &stderr)
		return stdout.String(), stderr.String()
	}

	t.Run("two usernames on one host each get their own credential", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["alice@github.com"] = [2]string{"alice", "alice-pw"}
		b.creds["bob@github.com"] = [2]string{"bob", "bob-pw"}
		if out, _ := get(b, "protocol=https\nhost=github.com\nusername=alice\n\n"); out != "username=alice\npassword=alice-pw\n" {
			t.Fatalf("alice got %q", out)
		}
		if out, _ := get(b, "protocol=https\nhost=github.com\nusername=bob\n\n"); out != "username=bob\npassword=bob-pw\n" {
			t.Fatalf("bob got %q", out)
		}
	})

	t.Run("no username never guesses among user@host items", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["alice@github.com"] = [2]string{"alice", "alice-pw"}
		b.creds["bob@github.com"] = [2]string{"bob", "bob-pw"}
		if out, _ := get(b, "protocol=https\nhost=github.com\n\n"); out != "" {
			t.Fatalf("got %q, want nothing", out)
		}
	})

	t.Run("no username uses the bare key even when user@host items exist", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["alice@github.com"] = [2]string{"alice", "alice-pw"}
		b.creds["github.com"] = [2]string{"carol", "carol-pw"}
		if out, _ := get(b, "protocol=https\nhost=github.com\n\n"); out != "username=carol\npassword=carol-pw\n" {
			t.Fatalf("got %q", out)
		}
	})

	t.Run("bare-key fallback when the stored username matches", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["github.com"] = [2]string{"alice", "alice-pw"}
		if out, _ := get(b, "protocol=https\nhost=github.com\nusername=alice\n\n"); out != "username=alice\npassword=alice-pw\n" {
			t.Fatalf("got %q", out)
		}
	})

	t.Run("no bare-key fallback when the stored username differs", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["github.com"] = [2]string{"alice", "alice-pw"}
		if out, _ := get(b, "protocol=https\nhost=github.com\nusername=bob\n\n"); out != "" {
			t.Fatalf("got %q, want nothing", out)
		}
	})

	t.Run("user@host wins over a bare entry", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["alice@github.com"] = [2]string{"alice", "new-pw"}
		b.creds["github.com"] = [2]string{"alice", "old-pw"}
		if out, _ := get(b, "protocol=https\nhost=github.com\nusername=alice\n\n"); out != "username=alice\npassword=new-pw\n" {
			t.Fatalf("got %q", out)
		}
	})

	t.Run("indeterminate read on user@host does not fall back to the bare key", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["github.com"] = [2]string{"alice", "alice-pw"}
		fb := &failingBareReadBackend{fakeGitCredentialBackend: b, bare: "alice@github.com"}
		out, errOut := get(fb, "protocol=https\nhost=github.com\nusername=alice\n\n")
		if out != "" || !strings.Contains(errOut, "keychain locked") {
			t.Fatalf("got stdout %q stderr %q, want nothing and a report", out, errOut)
		}
	})
}

func TestRunGitCredentialHelper_EraseUserKeyed(t *testing.T) {
	erase := func(b backend.Backend, user string) string {
		var stdout, stderr bytes.Buffer
		runGitCredentialHelper(b, "erase", strings.NewReader("protocol=https\nhost=github.com\nusername="+user+"\n\n"), &stdout, &stderr)
		return stderr.String()
	}

	t.Run("erase clears user@host and a same-user bare entry, not another account", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["alice@github.com"] = [2]string{"alice", "alice-pw"}
		b.creds["bob@github.com"] = [2]string{"bob", "bob-pw"}
		b.creds["github.com"] = [2]string{"alice", "alice-pw"}
		erase(b, "alice")
		if _, ok := b.creds["alice@github.com"]; ok {
			t.Fatal("alice@github.com was not erased")
		}
		if _, ok := b.creds["github.com"]; ok {
			t.Fatal("alice's bare entry was not erased")
		}
		if _, ok := b.creds["bob@github.com"]; !ok {
			t.Fatal("bob's entry was erased")
		}
	})

	t.Run("erase leaves a bare entry for a different username", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["alice@github.com"] = [2]string{"alice", "alice-pw"}
		b.creds["github.com"] = [2]string{"bob", "bob-pw"}
		erase(b, "alice")
		if _, ok := b.creds["alice@github.com"]; ok {
			t.Fatal("alice@github.com was not erased")
		}
		if _, ok := b.creds["github.com"]; !ok {
			t.Fatal("a bare entry for another username was erased")
		}
	})

	t.Run("erase with only a same-user bare entry clears it", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["github.com"] = [2]string{"alice", "alice-pw"}
		erase(b, "alice")
		if _, ok := b.creds["github.com"]; ok {
			t.Fatal("the same-user bare entry was not erased")
		}
	})

	t.Run("erase leaves a bare entry with no stored username", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["github.com"] = [2]string{"", "anon"}
		erase(b, "alice")
		if _, ok := b.creds["github.com"]; !ok {
			t.Fatal("a username-less bare entry was erased")
		}
	})

	t.Run("erase leaves an unreadable bare entry and reports it", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["github.com"] = [2]string{"alice", "alice-pw"}
		fb := &failingBareReadBackend{fakeGitCredentialBackend: b, bare: "github.com"}
		errOut := erase(fb, "alice")
		if _, ok := b.creds["github.com"]; !ok {
			t.Fatal("an unreadable bare entry was erased")
		}
		if !strings.Contains(errOut, "leaving it as is") {
			t.Fatalf("got stderr %q, want a report", errOut)
		}
	})

	t.Run("refused user@host erase does not touch the bare entry", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["alice@github.com"] = [2]string{"bob", "x"} // account mismatch: refused
		b.creds["github.com"] = [2]string{"alice", "alice-pw"}
		erase(b, "alice")
		if _, ok := b.creds["github.com"]; !ok {
			t.Fatal("bare entry erased although the user@host erase was refused")
		}
	})
}

func TestRunGitCredentialHelper_GetSoleUserItem(t *testing.T) {
	get := func(b backend.Backend, input string) (string, string) {
		var stdout, stderr bytes.Buffer
		runGitCredentialHelper(b, "get", strings.NewReader(input), &stdout, &stderr)
		return stdout.String(), stderr.String()
	}
	const req = "protocol=https\nhost=github.com\n\n"

	t.Run("exactly one user@host item is returned for a username-less get", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["alice@github.com"] = [2]string{"alice", "alice-pw"}
		b.creds["bob@gitlab.com"] = [2]string{"bob", "bob-pw"}
		b.creds["carol@sub.github.com"] = [2]string{"carol", "carol-pw"}
		if out, _ := get(b, req); out != "username=alice\npassword=alice-pw\n" {
			t.Fatalf("got %q", out)
		}
	})

	t.Run("zero items: nothing", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["bob@gitlab.com"] = [2]string{"bob", "bob-pw"}
		if out, errOut := get(b, req); out != "" || errOut != "" {
			t.Fatalf("got stdout %q stderr %q, want nothing", out, errOut)
		}
	})

	t.Run("several items: nothing", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["alice@github.com"] = [2]string{"alice", "a"}
		b.creds["bob@github.com"] = [2]string{"bob", "b"}
		if out, _ := get(b, req); out != "" {
			t.Fatalf("got %q, want nothing", out)
		}
	})

	t.Run("bare key wins over a sole user@host item", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["alice@github.com"] = [2]string{"alice", "a"}
		b.creds["github.com"] = [2]string{"carol", "c"}
		if out, _ := get(b, req); out != "username=carol\npassword=c\n" {
			t.Fatalf("got %q", out)
		}
	})

	t.Run("a username containing @ is matched by its stored username", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["a@b.org@github.com"] = [2]string{"a@b.org", "pw"}
		if out, _ := get(b, req); out != "username=a@b.org\npassword=pw\n" {
			t.Fatalf("got %q", out)
		}
	})

	t.Run("candidate whose stored username does not match its key is not returned", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["x@github.com"] = [2]string{"someone-else", "pw"}
		if out, _ := get(b, req); out != "" {
			t.Fatalf("got %q, want nothing", out)
		}
	})

	t.Run("a bare key containing @ is never enumerated", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["alice@x@github.com"] = [2]string{"alice", "pw"}
		if out, _ := get(b, "protocol=https\nhost=x@github.com\n\n"); out != "" {
			t.Fatalf("got %q, want nothing", out)
		}
	})

	t.Run("list failure is reported and nothing is guessed", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["alice@github.com"] = [2]string{"alice", "a"}
		fb := &failingListBackend{fakeGitCredentialBackend: b, err: &backend.ErrUnavailable{Reason: "keychain locked"}}
		out, errOut := get(fb, req)
		if out != "" || !strings.Contains(errOut, "keychain locked") {
			t.Fatalf("got stdout %q stderr %q, want nothing and a report", out, errOut)
		}
	})

	t.Run("unsupported list is a silent miss", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		fb := &failingListBackend{fakeGitCredentialBackend: b, err: &backend.ErrNotSupported{}}
		if out, errOut := get(fb, req); out != "" || errOut != "" {
			t.Fatalf("got stdout %q stderr %q, want nothing", out, errOut)
		}
	})

	t.Run("named get: no diagnostics when the user key misses but the bare fallback hits, nor on a full miss", func(t *testing.T) {
		b := newFakeGitCredentialBackend()
		b.creds["github.com"] = [2]string{"alice", "a"}
		if out, errOut := get(b, "protocol=https\nhost=github.com\nusername=alice\n\n"); out != "username=alice\npassword=a\n" || errOut != "" {
			t.Fatalf("got stdout %q stderr %q", out, errOut)
		}
		if out, errOut := get(b, "protocol=https\nhost=github.com\nusername=zed\n\n"); out != "" || errOut != "" {
			t.Fatalf("got stdout %q stderr %q, want a silent miss", out, errOut)
		}
	})
}

type failingListBackend struct {
	*fakeGitCredentialBackend
	err error
}

func (f *failingListBackend) List() ([]string, error) { return nil, f.err }
