package peek

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// QUIC (RFC 9000) carries the TLS ClientHello in CRYPTO frames of the client's Initial
// packets. Initial packets are encrypted with keys derived from the Destination Connection ID
// and a public salt (RFC 9001 section 5.2, RFC 9369 section 3.3.1), so any observer can read
// them: QUICPeek does exactly that, to learn the server name of a QUIC flow without TLS
// inspection. The input is untrusted; every length is checked and buffering is bounded.

const (
	quicV1 = 0x00000001
	quicV2 = 0x6b3343cf

	// maxQUICPackets bounds the Initial packets QUICPeek reads; a ClientHello with a
	// post-quantum key share fits in two.
	maxQUICPackets = 3
	// maxQUICCrypto bounds the CRYPTO data QUICPeek buffers.
	maxQUICCrypto = 8 << 10
	// maxQUICDatagrams bounds the datagrams QUICPeek reads, whatever they hold: a flow whose
	// ClientHello is not complete by then is not readable (it counts as nameless).
	maxQUICDatagrams = 4
	// minInitialDatagram is the smallest datagram a client may send an Initial in (RFC 9000
	// section 14.1); servers drop smaller ones.
	minInitialDatagram = 1200
	// maxCIDLen is the longest connection ID in QUIC v1 and v2.
	maxCIDLen = 20
)

var (
	saltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	saltV2 = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

// QUICPeek reads the server name from the first datagrams a client sends on a QUIC flow.
// Feed datagrams in arrival order with Add until it returns Found or NotApplicable. The zero
// value is ready to use. It is not safe for concurrent use.
type QUICPeek struct {
	done    bool
	sni     string
	res     Result
	version uint32
	keys    *quicKeys
	packets int
	dgrams  int    // datagrams read
	recv    int    // bytes of the datagrams read
	buf     []byte // CRYPTO data by offset
	filled  []bool // which bytes of buf arrived
}

// Add reads one UDP datagram. It returns the server name (lowercase, no trailing dot) with
// Found once the ClientHello is complete ("" if it has no SNI), NeedMore while it is not,
// and NotApplicable when the flow is not QUIC v1/v2, the packets are malformed or do not
// decrypt, or the limits are passed. After Found or NotApplicable, Add returns the same
// answer.
func (q *QUICPeek) Add(datagram []byte) (string, Result) {
	if q.done {
		return q.sni, q.res
	}
	q.dgrams++
	q.recv += len(datagram)
	if err := q.read(datagram); err != nil {
		return q.finish("", NotApplicable)
	}
	sni, r := q.check()
	if r == NeedMore && q.dgrams >= maxQUICDatagrams {
		return q.finish("", NotApplicable)
	}
	return sni, r
}

func (q *QUICPeek) finish(sni string, r Result) (string, Result) {
	q.done, q.sni, q.res = true, sni, r
	q.buf, q.filled, q.keys = nil, nil, nil
	return sni, r
}

var errQUIC = errors.New("not a QUIC client Initial")

// read processes the packets coalesced in one datagram.
func (q *QUICPeek) read(d []byte) error {
	initials, size := 0, len(d)
	for first := true; len(d) > 0; first = false {
		if d[0]&0x80 == 0 { // short header: only valid after the long-header packets
			if first {
				return errQUIC
			}
			break
		}
		n, initial, err := q.packet(d)
		if err != nil {
			return err
		}
		if initial {
			initials++
		}
		d = d[n:]
	}
	if initials == 0 && q.keys == nil {
		return errQUIC
	}
	if initials > 0 && size < minInitialDatagram {
		return errQUIC
	}
	return nil
}

// packet processes the long-header packet at the start of d and returns its length.
func (q *QUICPeek) packet(d []byte) (int, bool, error) {
	r := reader{b: d}
	b0 := r.u8()
	vb := r.bytes(4)
	if r.bad || b0&0x40 == 0 { // fixed bit
		return 0, false, errQUIC
	}
	version := binary.BigEndian.Uint32(vb)
	if version != quicV1 && version != quicV2 {
		return 0, false, errQUIC // includes version negotiation (0)
	}
	if q.version != 0 && version != q.version {
		return 0, false, errQUIC
	}
	q.version = version
	dcidLen := int(r.u8())
	if dcidLen > maxCIDLen {
		return 0, false, errQUIC
	}
	dcid := r.bytes(dcidLen)
	scidLen := int(r.u8())
	if scidLen > maxCIDLen {
		return 0, false, errQUIC
	}
	r.skip(scidLen)
	typ := b0 >> 4 & 3
	if version == quicV2 {
		typ = (typ + 3) & 3 // v2 types are v1 types plus one: map them back
	}
	switch typ {
	case 0: // Initial
	case 1, 2: // 0-RTT, Handshake: skip
		length := r.varint()
		if r.bad || length > uint64(r.len()) {
			return 0, false, errQUIC
		}
		return len(d) - r.len() + int(length), false, nil
	default: // Retry: never sent by a client
		return 0, false, errQUIC
	}
	tokenLen := r.varint()
	if r.bad || tokenLen > uint64(r.len()) {
		return 0, false, errQUIC
	}
	r.skip(int(tokenLen))
	length := r.varint()
	if r.bad || length > uint64(r.len()) {
		return 0, false, errQUIC
	}
	pnOff := len(d) - r.len()
	end := pnOff + int(length)
	q.packets++
	if q.packets > maxQUICPackets {
		return 0, false, errQUIC
	}
	if q.keys == nil {
		k, err := initialKeys(version, dcid)
		if err != nil {
			return 0, false, err
		}
		q.keys = k
	}
	payload, err := q.keys.open(d[:end], pnOff)
	if err != nil {
		return 0, false, err
	}
	if err := q.frames(payload); err != nil {
		return 0, false, err
	}
	return end, true, nil
}

// frames reads the frames of a decrypted client Initial payload (RFC 9000 section 17.2.2:
// PADDING, PING, ACK, CRYPTO and CONNECTION_CLOSE only).
func (q *QUICPeek) frames(p []byte) error {
	r := reader{b: p}
	for r.len() > 0 {
		switch typ := r.varint(); typ {
		case 0x00, 0x01: // PADDING, PING
		case 0x02, 0x03: // ACK
			r.varint() // largest acknowledged
			r.varint() // ack delay
			ranges := r.varint()
			r.varint() // first range
			if ranges > uint64(r.len()) {
				return errQUIC
			}
			for i := uint64(0); i < ranges && !r.bad; i++ {
				r.varint() // gap
				r.varint() // range length
			}
			if typ == 0x03 {
				r.varint() // ECT0, ECT1, ECN-CE
				r.varint()
				r.varint()
			}
		case 0x06: // CRYPTO
			off := r.varint()
			n := r.varint()
			// Buffered data grows with the bytes received (at most twice), not with the
			// offsets a packet claims.
			if r.bad || n > uint64(r.len()) || off > maxQUICCrypto || off+n > maxQUICCrypto || off+n > 2*uint64(q.recv) {
				return errQUIC
			}
			q.store(int(off), r.bytes(int(n)))
		default: // CONNECTION_CLOSE and anything not allowed in an Initial
			return errQUIC
		}
		if r.bad {
			return errQUIC
		}
	}
	return nil
}

// store copies CRYPTO data at off; bytes already received are kept.
func (q *QUICPeek) store(off int, data []byte) {
	if end := off + len(data); end > len(q.buf) {
		q.buf = append(q.buf, make([]byte, end-len(q.buf))...)
		q.filled = append(q.filled, make([]bool, end-len(q.filled))...)
	}
	for i, c := range data {
		if !q.filled[off+i] {
			q.buf[off+i], q.filled[off+i] = c, true
		}
	}
}

// check parses the ClientHello once its bytes are contiguous from offset 0.
func (q *QUICPeek) check() (string, Result) {
	n := 0
	for n < len(q.filled) && q.filled[n] {
		n++
	}
	if n >= 1 && q.buf[0] != 1 { // client_hello
		return q.finish("", NotApplicable)
	}
	if n < 4 {
		return "", NeedMore
	}
	l := int(q.buf[1])<<16 | int(q.buf[2])<<8 | int(q.buf[3])
	if 4+l > maxQUICCrypto {
		return q.finish("", NotApplicable)
	}
	if n < 4+l {
		return "", NeedMore
	}
	sni, r := parseClientHello(q.buf[4 : 4+l])
	return q.finish(sni, r)
}

// quicKeys are the client Initial keys of one connection.
type quicKeys struct {
	key, iv, hp []byte
	aead        cipher.AEAD
	hpBlock     cipher.Block
}

// initialKeys derives the client Initial keys from the client's first Destination
// Connection ID (RFC 9001 section 5.2; RFC 9369 section 3.3).
func initialKeys(version uint32, dcid []byte) (*quicKeys, error) {
	salt, pfx := saltV1, "quic "
	if version == quicV2 {
		salt, pfx = saltV2, "quicv2 "
	}
	initial, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		return nil, err
	}
	client, err := expandLabel(initial, "client in", sha256.Size)
	if err != nil {
		return nil, err
	}
	k := &quicKeys{}
	if k.key, err = expandLabel(client, pfx+"key", 16); err != nil {
		return nil, err
	}
	if k.iv, err = expandLabel(client, pfx+"iv", 12); err != nil {
		return nil, err
	}
	if k.hp, err = expandLabel(client, pfx+"hp", 16); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(k.key)
	if err != nil {
		return nil, err
	}
	if k.aead, err = cipher.NewGCM(block); err != nil {
		return nil, err
	}
	if k.hpBlock, err = aes.NewCipher(k.hp); err != nil {
		return nil, err
	}
	return k, nil
}

// expandLabel is HKDF-Expand-Label (RFC 8446 section 7.1) with an empty context.
func expandLabel(secret []byte, label string, n int) ([]byte, error) {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = append(info, byte(n>>8), byte(n), byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)
	return hkdf.Expand(sha256.New, secret, string(info), n)
}

// mask is the AES-ECB header protection mask for a 16-byte sample (RFC 9001 section 5.4.3).
func (k *quicKeys) mask(sample []byte) []byte {
	m := make([]byte, aes.BlockSize)
	k.hpBlock.Encrypt(m, sample)
	return m
}

// open removes header protection from the packet pkt (header and payload, pnOff the offset of
// the packet number) and decrypts its payload. pkt is not modified.
func (k *quicKeys) open(pkt []byte, pnOff int) ([]byte, error) {
	if pnOff+4+aes.BlockSize > len(pkt) {
		return nil, errQUIC
	}
	mask := k.mask(pkt[pnOff+4 : pnOff+4+aes.BlockSize])
	b0 := pkt[0] ^ mask[0]&0x0f
	pnLen := int(b0&3) + 1
	hdr := make([]byte, pnOff+pnLen)
	copy(hdr, pkt)
	hdr[0] = b0
	var pn uint64
	for i := range pnLen {
		hdr[pnOff+i] ^= mask[1+i]
		pn = pn<<8 | uint64(hdr[pnOff+i])
	}
	nonce := make([]byte, len(k.iv))
	copy(nonce, k.iv)
	for i := range 8 {
		nonce[len(nonce)-1-i] ^= byte(pn >> (8 * i))
	}
	out, err := k.aead.Open(nil, nonce, pkt[pnOff+pnLen:], hdr)
	if err != nil {
		return nil, errQUIC
	}
	return out, nil
}

// varint reads a QUIC variable-length integer (RFC 9000 section 16).
func (r *reader) varint() uint64 {
	b := r.bytes(1)
	if b == nil {
		return 0
	}
	n := 1 << (b[0] >> 6)
	v := uint64(b[0] & 0x3f)
	rest := r.bytes(n - 1)
	if rest == nil && n > 1 {
		return 0
	}
	for _, c := range rest {
		v = v<<8 | uint64(c)
	}
	return v
}
