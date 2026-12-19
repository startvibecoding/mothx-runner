//go:build !linux

package runner

import (
	"context"
	"errors"
	"os"
)

func ServeResidentExec(context.Context, string, string, *os.File) error {
	return errors.New("resident exec-server requires Linux")
}
