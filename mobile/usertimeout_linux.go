package mobile

import (
	"time"

	"golang.org/x/sys/unix"
)

// setTCPUserTimeout closes the connection when sent data stays unacknowledged for d (Linux and
// Android).
func setTCPUserTimeout(fd uintptr, d time.Duration) error {
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, int(d.Milliseconds())) //nolint:gosec // G115: a file descriptor fits an int
}
