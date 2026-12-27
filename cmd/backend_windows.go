//go:build windows

package cmd

import (
	"github.com/asnowfix/secret/backend"
)

// platformBackends lists the Windows backends. There is only one today, but an unrecognised value is still a hard error rather than a
// silent fall-back (issue #7's design question 1) — this also matters for
// a value that arrives here via the WSL trampoline (cmd/backend_linux.go),
// since syscall.Exec passes the WSL side's environment through unchanged
// and a typo made on the Linux side should surface here rather than be
// swallowed.
var platformBackends = backendTable{
	{"credential-manager", func() backend.Backend { return backend.NewCredentialManager() }},
}

// windowsBackendNames lists the SECRET_BACKEND values platformBackends accepts.
var windowsBackendNames = platformBackends.names()

func selectBackend() (backend.Backend, error) {
	return platformBackends.resolve(backendEnvValue(), "windows")
}
