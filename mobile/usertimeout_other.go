//go:build !linux && !windows

package mobile

import (
	"errors"
	"time"
)

func setTCPUserTimeout(uintptr, time.Duration) error { return errors.ErrUnsupported }
