// Command docker-credential-secret is a Docker credential helper backed by the
// same platform-native secret store the `secret` CLI uses. Configure it with
// `"credsStore": "secret"` in Docker's config.json.
//
// Docker finds a credential helper by name on PATH and runs
// `docker-credential-<name> <store|get|erase|list|version>`, so this has to be
// its own binary. It stays outside the `secret` Cobra command tree for the
// same reason git-credential-secret does: `get` writes a plaintext secret to
// stdout and should only be reachable through this one entry point. See
// cmd/dockercredential.go.
package main

import "github.com/asnowfix/secret/cmd"

func main() {
	cmd.ServeDockerCredentialHelper()
}
