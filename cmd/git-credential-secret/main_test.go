package main

import (
	"strings"
	"testing"
)

// None of these cases reaches a secret store.
func TestRun(t *testing.T) {
	for _, tc := range []struct {
		name           string
		args           []string
		code           int
		stdout, stderr string
	}{
		{"long help", []string{"--help"}, 0, usage + "\n", ""},
		{"short help", []string{"-h"}, 0, usage + "\n", ""},
		{"no operation", nil, 1, "", usage + "\n"},
		{"too many arguments", []string{"get", "extra"}, 1, "", usage + "\n"},
		{"unknown operation is ignored", []string{"capability"}, 0, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr strings.Builder
			code := run(tc.args, strings.NewReader(""), &stdout, &stderr)
			if code != tc.code || stdout.String() != tc.stdout || stderr.String() != tc.stderr {
				t.Errorf("run(%q) = %d, stdout %q, stderr %q; want %d, %q, %q",
					tc.args, code, stdout.String(), stderr.String(), tc.code, tc.stdout, tc.stderr)
			}
		})
	}
}
