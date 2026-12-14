//go:build windows

package runner

import (
	"errors"
	"os"
)

func openSessionStdin(string) (*os.File, string, error) {
	return nil, "", errors.New("session scope is not implemented on Windows")
}
