package cmd

import (
	"io"
	"strings"
	"testing"

	"github.com/asnowfix/secret/backend"
)

func TestSkipUTF8BOM(t *testing.T) {
	bom := "\xEF\xBB\xBF"
	for name, tc := range map[string]struct{ in, want string }{
		"none":        {"host=a\n", "host=a\n"},
		"one":         {bom + "host=a\n", "host=a\n"},
		"two":         {bom + bom + "{}", "{}"},
		"empty":       {"", ""},
		"short":       {"\xEF\xBB", "\xEF\xBB"},
		"inside kept": {"a" + bom, "a" + bom},
		"only a bom":  {bom, ""},
	} {
		got, err := io.ReadAll(skipUTF8BOM(strings.NewReader(tc.in)))
		if err != nil || string(got) != tc.want {
			t.Errorf("%s: got %q, %v; want %q", name, got, err, tc.want)
		}
	}
}

func TestParseGitCredentialInputIgnoresBOM(t *testing.T) {
	in, err := parseGitCredentialInput(strings.NewReader("\xEF\xBB\xBF\xEF\xBB\xBFprotocol=https\nhost=a.invalid\n\n"))
	if err != nil || in.protocol != "https" || in.host != "a.invalid" {
		t.Errorf("got %+v, %v", in, err)
	}
}

func TestHandleDockerCredentialRequestSkipsBOM(t *testing.T) {
	const hub = "https://index.docker.io/v1/"
	bom := "\xEF\xBB\xBF"
	b := newFakeDockerBackend()
	h, _ := testDockerHelper(b, "linux")

	for _, tc := range []struct {
		action, in string
		wantOut    bool
	}{
		{"store", bom + bom + storeRequest(t, hub, "u", "s"), false},
		{"get", bom + bom + hub + "\n", true},
		{"erase", bom + hub + "\n", false},
	} {
		var out strings.Builder
		handled, err := handleDockerCredentialRequest(h, []string{tc.action}, strings.NewReader(tc.in), &out)
		if !handled || err != nil || (out.Len() > 0) != tc.wantOut {
			t.Errorf("%s: handled %v, err %v, out %q", tc.action, handled, err, out.String())
		}
	}
	if len(b.creds) != 0 {
		t.Errorf("erase should leave nothing, got %v", b.creds)
	}

	// An unknown server is reported as an error, not swallowed.
	if handled, err := handleDockerCredentialRequest(h, []string{"get"}, strings.NewReader(bom+"nope\n"), io.Discard); !handled || err == nil {
		t.Errorf("get of a missing entry: handled %v, err %v", handled, err)
	}
	for _, args := range [][]string{nil, {"list"}, {"version"}, {"--help"}, {"get", "extra"}} {
		if handled, err := handleDockerCredentialRequest(h, args, strings.NewReader(""), io.Discard); handled || err != nil {
			t.Errorf("%v: handled %v, err %v; want it left to credentials.Serve", args, handled, err)
		}
	}
}

func TestServeDockerCredentialsExit(t *testing.T) {
	b := newFakeDockerBackend()
	sel := func() (backend.Backend, error) { return b, nil }
	req := "\xEF\xBB\xBF" + storeRequest(t, "https://a.invalid", "u", "s")

	exit := -1
	var out strings.Builder
	serveDockerCredentials([]string{"store"}, sel, strings.NewReader(req), &out, io.Discard, func(c int) { exit = c })
	if exit != -1 || out.Len() != 0 || len(b.creds) != 1 {
		t.Errorf("store: exit %d, out %q, creds %v", exit, out.String(), b.creds)
	}

	serveDockerCredentials([]string{"get"}, sel, strings.NewReader("\xEF\xBB\xBFnope.invalid\n"), &out, io.Discard, func(c int) { exit = c })
	if exit != 1 || out.Len() == 0 {
		t.Errorf("failing get: exit %d, out %q", exit, out.String())
	}
}
