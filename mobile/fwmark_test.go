package mobile

import (
	"bytes"
	"testing"
)

// The mark must come before the peer: WireGuard reads device settings first.
func TestUAPIFullMark(t *testing.T) {
	k, err := newWGKey()
	if err != nil {
		t.Fatal(err)
	}
	s := &session{key: k, edgePub: make([]byte, 32), endpoint: "192.0.2.1:51820"}
	if b := uapiFull(s, 0); bytes.Contains(b, []byte("fwmark")) {
		t.Error("mark set without a socket mark")
	}
	b := uapiFull(s, 0x6f73)
	m, p := bytes.Index(b, []byte("\nfwmark=28531\n")), bytes.Index(b, []byte("\npublic_key="))
	if m < 0 || m > p {
		t.Errorf("fwmark at %d, peer at %d", m, p)
	}
}
