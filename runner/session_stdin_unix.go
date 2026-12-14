//go:build !windows

package runner

import (
	"fmt"
	"os"
	"syscall"
)

// openSessionStdin creates a FIFO and opens both ends. Passing the *os.File
// directly to os/exec avoids the stdin copier goroutine, so cmd.Wait cannot
// deadlock when the persistent shell exits while the protocol writer is still
// open.
func openSessionStdin(dir string) (*os.File, string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", err
	}
	path := dir + "/stdin.fifo"
	_ = os.Remove(path)
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		return nil, "", fmt.Errorf("create session pipe: %w", err)
	}
	file, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		_ = os.Remove(path)
		return nil, "", fmt.Errorf("open session pipe: %w", err)
	}
	return file, path, nil
}
