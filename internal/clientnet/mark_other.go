//go:build !linux

package clientnet

// MarkSocket is a no-op outside Linux; socket marking is only used for Linux policy
// routing and the nftables kill switch.
func MarkSocket(_ int, _ uint32) error {
	return nil
}
