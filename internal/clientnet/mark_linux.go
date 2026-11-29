//go:build linux

package clientnet

import "golang.org/x/sys/unix"

// MarkSocket sets SO_MARK on the socket file descriptor fd. Setting a mark requires
// CAP_NET_ADMIN, so unprivileged processes cannot spoof the client's mesh mark.
func MarkSocket(fd int, mark uint32) error {
	return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(mark))
}
