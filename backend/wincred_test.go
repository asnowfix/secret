//go:build windows

package backend

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func mustUTF16Ptr(t *testing.T, s string) *uint16 {
	t.Helper()
	p, err := windows.UTF16PtrFromString(s)
	if err != nil {
		t.Fatalf("UTF16PtrFromString(%q): %v", s, err)
	}
	return p
}

func TestFilterGenericTargetNames(t *testing.T) {
	creds := []*nativeCredential{
		{Type: credTypeGeneric, TargetName: mustUTF16Ptr(t, "github.com")},
		{Type: 2 /* CRED_TYPE_DOMAIN_PASSWORD */, TargetName: mustUTF16Ptr(t, "corp.local")},
		{Type: credTypeGeneric, TargetName: mustUTF16Ptr(t, "example.com")},
		{Type: credTypeGeneric, TargetName: nil},
	}

	got := filterGenericTargetNames(creds)
	want := []string{"example.com", "github.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("filterGenericTargetNames() = %v, want %v", got, want)
	}
}

// TestFilterGenericTargetNames_LegacyPrefix: enumerating all credentials
// reports generic targets as "LegacyGeneric:target=<name>" (#87).
func TestFilterGenericTargetNames_LegacyPrefix(t *testing.T) {
	creds := []*nativeCredential{
		{Type: credTypeGeneric, TargetName: mustUTF16Ptr(t, "LegacyGeneric:target=docker-credential::https://x.invalid")},
		{Type: credTypeGeneric, TargetName: mustUTF16Ptr(t, "example.com")},
	}
	got := filterGenericTargetNames(creds)
	want := []string{"docker-credential::https://x.invalid", "example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("filterGenericTargetNames() = %v, want %v", got, want)
	}
}

// TestFilterGenericTargetNames_Dedup guards the assumption the review
// flagged as untested: CredEnumerateW is not documented to guarantee unique
// TargetName values per credential type, so filterGenericTargetNames must
// dedupe like the other backends' List() implementations do.
func TestFilterGenericTargetNames_Dedup(t *testing.T) {
	creds := []*nativeCredential{
		{Type: credTypeGeneric, TargetName: mustUTF16Ptr(t, "github.com")},
		{Type: credTypeGeneric, TargetName: mustUTF16Ptr(t, "github.com")},
		{Type: credTypeGeneric, TargetName: mustUTF16Ptr(t, "example.com")},
	}

	got := filterGenericTargetNames(creds)
	want := []string{"example.com", "github.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("filterGenericTargetNames() = %v, want %v", got, want)
	}
}

func TestFilterGenericTargetNames_Empty(t *testing.T) {
	got := filterGenericTargetNames(nil)
	if len(got) != 0 {
		t.Errorf("filterGenericTargetNames(nil) = %v, want empty", got)
	}
}

// TestClassifyCredError_NotFound guards the "genuinely absent" path:
// ERROR_NOT_FOUND — and only ERROR_NOT_FOUND — must map to *ErrNotFound, the
// type classifySetTarget (cmd/set.go) trusts as "safe to create new".
func TestClassifyCredError_NotFound(t *testing.T) {
	err := classifyCredError("svc", "read", windows.ERROR_NOT_FOUND)
	var notFound *ErrNotFound
	if !errors.As(err, &notFound) {
		t.Fatalf("classifyCredError(ERROR_NOT_FOUND) = %v (%T), want *ErrNotFound", err, err)
	}
	if notFound.Service != "svc" {
		t.Errorf("ErrNotFound.Service = %q, want %q", notFound.Service, "svc")
	}
}

// TestClassifyCredError_OtherFailure guards the bug this fixes (#32): any
// Win32 error other than the confirmed ERROR_NOT_FOUND sentinel must surface
// as *ErrUnavailable, not be collapsed into *ErrNotFound — otherwise
// classifySetTarget concludes "safe to create new" on a real failure (e.g.
// access denied, an invalid logon session) instead of refusing.
func TestClassifyCredError_OtherFailure(t *testing.T) {
	cases := []error{
		windows.ERROR_ACCESS_DENIED,
		windows.ERROR_NO_SUCH_LOGON_SESSION,
		windows.ERROR_INVALID_PARAMETER,
		windows.ERROR_INVALID_FLAGS,
	}
	for _, e := range cases {
		err := classifyCredError("svc", "read", e)
		var unavailable *ErrUnavailable
		if !errors.As(err, &unavailable) {
			t.Errorf("classifyCredError(%v) = %v (%T), want *ErrUnavailable", e, err, err)
			continue
		}
		if !strings.Contains(unavailable.Reason, "svc") {
			t.Errorf("ErrUnavailable.Reason = %q, want it to mention service %q", unavailable.Reason, "svc")
		}
	}
}

// TestClassifyCredError_OpInMessage guards that the operation name (read vs.
// delete) makes it into the error, since Delete and credReadW share this
// classifier but fail on different Win32 calls.
func TestClassifyCredError_OpInMessage(t *testing.T) {
	err := classifyCredError("svc", "delete", windows.ERROR_ACCESS_DENIED)
	var unavailable *ErrUnavailable
	if !errors.As(err, &unavailable) {
		t.Fatalf("classifyCredError(delete, ERROR_ACCESS_DENIED) = %v (%T), want *ErrUnavailable", err, err)
	}
	if !strings.Contains(unavailable.Reason, "delete") {
		t.Errorf("ErrUnavailable.Reason = %q, want it to mention op %q", unavailable.Reason, "delete")
	}
}

// TestUsernameFromCred_NullUserName guards #48: CredReadW succeeding with a
// NULL UserName means the credential exists but carries no username, not
// that nothing was found. usernameFromCred (and therefore GetUsername) must
// report "" here, never *ErrNotFound — see the doc comment on
// usernameFromCred for why either call site misreading this as "absent"
// is data-loss shaped (skipped overwrite confirmation in cmd/set.go, an
// unauthorised delete in cmd/gitcredential.go).
//
// The "CredReadW succeeds while UserName is NULL" sequence itself is
// inferred from CREDENTIALW's field semantics, not observed against a real
// Credential Manager; this test only pins down what this codebase does once
// that sequence occurs, not that it does occur.
func TestUsernameFromCred_NullUserName(t *testing.T) {
	got := usernameFromCred(&nativeCredential{UserName: nil})
	if got != "" {
		t.Fatalf("usernameFromCred(NULL UserName) = %q, want \"\"", got)
	}
}

// TestUsernameFromCred_SetUserName guards the ordinary path alongside the
// NULL case above, so a future change to usernameFromCred can't fix one at
// the expense of the other.
func TestUsernameFromCred_SetUserName(t *testing.T) {
	got := usernameFromCred(&nativeCredential{UserName: mustUTF16Ptr(t, "bob")})
	if got != "bob" {
		t.Fatalf("usernameFromCred(UserName: %q) = %q, want %q", "bob", got, "bob")
	}
}

// #84: git-credential-secret keys credentials on "user@host". Credential
// Manager's TargetName is an opaque string, so '@' round-trips through the
// UTF-16 conversion and enumeration unchanged, and user@host, a second user
// and the bare host remain three distinct names.
func TestFilterGenericTargetNames_ServiceWithAtSign(t *testing.T) {
	creds := []*nativeCredential{
		{Type: credTypeGeneric, TargetName: mustUTF16Ptr(t, "bob@github.com")},
		{Type: credTypeGeneric, TargetName: mustUTF16Ptr(t, "alice@github.com")},
		{Type: credTypeGeneric, TargetName: mustUTF16Ptr(t, "github.com")},
	}
	got := filterGenericTargetNames(creds)
	want := []string{"alice@github.com", "bob@github.com", "github.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("filterGenericTargetNames() = %v, want %v", got, want)
	}
}

// TestCredentialManagerList_RealStore writes a real credential and checks
// that List reports its bare name, usable with GetUsername and Delete (#87).
// Windows reports generic targets from CredEnumerateW with a
// "LegacyGeneric:target=" prefix, which a fabricated nativeCredential cannot
// reproduce. Runs wherever Credential Manager is usable (CI windows-latest).
func TestCredentialManagerList_RealStore(t *testing.T) {
	c := &CredentialManager{}
	if err := c.IsAvailable(); err != nil {
		t.Skipf("Credential Manager unavailable: %v", err)
	}
	service := "secret-test-87-" + strings.ReplaceAll(t.Name(), "/", "-") + ".invalid"
	if err := c.Add(service, "user87", "pw87"); err != nil {
		t.Skipf("cannot write to Credential Manager here: %v", err)
	}
	t.Cleanup(func() { _ = c.Delete(service) })

	names, err := c.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	found := false
	for _, n := range names {
		if strings.HasPrefix(n, legacyGenericTargetPrefix) {
			t.Errorf("List returned a prefixed name %q", n)
		}
		if n == service {
			found = true
		}
	}
	if !found {
		t.Fatalf("List did not return %q", service)
	}
	if u, err := c.GetUsername(service); err != nil || u != "user87" {
		t.Errorf("GetUsername(%q) = %q, %v", service, u, err)
	}
}
