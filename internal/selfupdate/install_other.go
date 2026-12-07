//go:build !windows

package selfupdate

import (
	"context"
	"errors"
	"os"
)

func secureDir(path string) error {
	return os.MkdirAll(path, 0700)
}

// Install is unsupported on non-Windows platforms.
func Install(_ context.Context, _, _ string) error {
	return errors.New("self-update is only supported on Windows")
}
