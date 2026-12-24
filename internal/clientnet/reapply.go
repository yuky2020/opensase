package clientnet

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// ErrKeptOld reports that Reapply could not install the new settings and the old ones are
// active: the tunnel can stay up, and the next change tries again.
var ErrKeptOld = errors.New("network settings not changed")

// HoldKillSwitch installs a second copy of c's kill switch and returns the function that
// removes it. See Reapply.
func HoldKillSwitch(ctx context.Context, c Config, log *slog.Logger) (release func(), err error) {
	if log == nil {
		log = slog.Default()
	}
	return holdKillSwitchPlatform(ctx, c, log)
}

// HoldForUpdate keeps c's kill switch in place while an update replaces this process (ADR-0065).
// It ends by itself after limit, or when the new version calls ReleaseUpdateHold with the same
// dir, a directory that only the system can write. Linux does not use it.
func HoldForUpdate(ctx context.Context, dir string, c Config, limit time.Duration, log *slog.Logger) error {
	if log == nil {
		log = slog.Default()
	}
	return holdForUpdatePlatform(ctx, dir, c, limit, log)
}

// ReleaseUpdateHold removes what HoldForUpdate left. Without a hold it does nothing.
func ReleaseUpdateHold(ctx context.Context, dir string) error {
	return releaseUpdateHoldPlatform(ctx, dir)
}

// Reapply replaces the settings old, installed with undoOld, by next while the tunnel stays
// up. With the kill switch on in old, a second copy of it blocks traffic outside the tunnel
// until next is in place. configure and hold are Configure and HoldKillSwitch, or a test's.
//
// It returns the function that undoes what is active afterwards:
//   - err == nil: next is.
//   - err wraps ErrKeptOld: old still is, or is again.
//   - any other err: neither could be installed and the caller must stop the tunnel. If next
//     asks for the kill switch, undo removes the copy that still blocks; the caller keeps it
//     until the user disconnects. Otherwise undo is nil.
func Reapply(ctx context.Context, old, next Config, undoOld func(), configure func(context.Context, Config) (func(), error), hold func(context.Context, Config) (func(), error)) (undo func(), err error) {
	release := func() {}
	held := false
	if old.KillSwitch {
		r, err := hold(ctx, old)
		if err != nil {
			return undoOld, fmt.Errorf("%w: hold the kill switch: %w", ErrKeptOld, err)
		}
		release, held = r, true
	}
	undoOld()
	undo, err = configure(ctx, next)
	if err == nil {
		release()
		return undo, nil
	}
	undo, oldErr := configure(ctx, old)
	if oldErr == nil {
		release()
		return undo, fmt.Errorf("%w: %w", ErrKeptOld, err)
	}
	if held && next.KillSwitch {
		return release, err
	}
	release()
	return nil, err
}
