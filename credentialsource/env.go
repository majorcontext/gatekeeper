package credentialsource

import (
	"context"
	"errors"
	"fmt"
	"os"
)

// ErrEmpty reports that the operator left a credential empty on purpose, so
// another fetch cannot succeed.
var ErrEmpty = errors.New("the credential is empty")

type envSource struct {
	varName string
}

// NewEnvSource creates a CredentialSource that reads from an environment variable.
func NewEnvSource(varName string) CredentialSource {
	return &envSource{varName: varName}
}

func (s *envSource) Fetch(_ context.Context) (string, error) {
	val, set := os.LookupEnv(s.varName)
	if set && val == "" {
		return "", fmt.Errorf("environment variable %s: %w", s.varName, ErrEmpty)
	}
	if val == "" {
		return "", fmt.Errorf("environment variable %s is not set", s.varName)
	}
	return val, nil
}

func (s *envSource) Type() string { return "env" }
