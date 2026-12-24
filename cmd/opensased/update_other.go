//go:build !windows && !linux

package main

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/yuky2020/opensase/internal/desktop"
)

func runApplyUpdate() int {
	fmt.Fprintln(os.Stderr, "apply-update is only supported on Linux")
	return 1
}

func newDesktopUpdater(_ string, _ *slog.Logger) desktop.Updater {
	return nil
}
