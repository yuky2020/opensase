//go:build !linux

package clientnet

import (
	"context"
	"log/slog"
	"time"
)

// On Windows the kill switch still ends with the process that installed it.
func holdForUpdatePlatform(context.Context, string, Config, time.Duration, *slog.Logger) error {
	return nil
}

func releaseUpdateHoldPlatform(context.Context, string) error { return nil }
