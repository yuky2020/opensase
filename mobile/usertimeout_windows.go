package mobile

import (
	"time"

	"golang.org/x/sys/windows"
)

// tcpMaxRT is TCP_MAXRT (ws2ipdef.h): seconds to retransmit before the connection is closed.
const tcpMaxRT = 5

// setTCPUserTimeout closes the connection when sent data stays unacknowledged for d.
func setTCPUserTimeout(fd uintptr, d time.Duration) error {
	return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_TCP, tcpMaxRT, int(d.Seconds()))
}
