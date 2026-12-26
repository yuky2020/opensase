//go:build !linux && !windows

package clientnet

import (
	"context"
	"log/slog"
	"time"
)

func holdForUpdatePlatform(context.Context, string, Config, time.Duration, *slog.Logger) error {
	return nil
}

func releaseUpdateHoldPlatform(context.Context, string) error { return nil }
