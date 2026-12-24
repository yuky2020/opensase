package edge

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"slices"
	"sync"
	"time"

	"github.com/yuky2020/opensase/internal/isolation/safecopy"
)

// Files that users of isolation sessions may take as a safe copy (ADR-0073). They live in this
// Edge's memory only, and end with their session.

const (
	maxSessionFiles = 3
	maxCopyMemory   = 200 << 20 // originals and copies of all sessions
	copyTicketTTL   = 60 * time.Second
)

// States of a file, as the viewer sees them.
const (
	copyOffered    = "offered"
	copyConverting = "converting"
	copyReady      = "ready"   // the ticket fetches the copy once
	copyRefused    = "refused" // see the reason
)

// Reasons of copyRefused; also outcomes in flow records.
const (
	copyUnsupported = "unsupported"
	copyTooLarge    = "too-large"
	copyPassword    = "password"
	copyUnscanned   = "unscanned"
	copyFailed      = "failed"
	copyBusy        = "busy" // no memory or no converter now
	copyExpired     = "expired"
	copyDelivered   = "delivered" // flow records only
)

// copyInfo is what is known about a file without its content.
type copyInfo struct {
	Name   string // cleaned, for display
	Host   string // the host that served it
	Type   safecopy.Type
	Size   int64
	SHA256 string
}

type copyFile struct {
	copyInfo
	id       string
	state    string
	reason   string
	data     []byte // original; nil once converted or refused
	pdf      []byte
	ticket   string
	reserved int
	cancel   context.CancelFunc // of the conversion
	expiry   *time.Timer
}

// fileView is a file in the viewer's list.
type fileView struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Host   string `json:"host"`
	Size   int64  `json:"size,omitempty"`
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
	Ticket string `json:"ticket,omitempty"`
}

type sessionFiles struct {
	files   []*copyFile
	version uint64
	changed chan struct{} // closed and replaced at each change
}

// copyStore holds the files of all sessions.
type copyStore struct {
	ttl time.Duration

	mu       sync.Mutex
	max      int
	used     int
	sessions map[string]*sessionFiles
}

func newCopyStore() *copyStore {
	return &copyStore{ttl: copyTicketTTL, max: maxCopyMemory, sessions: map[string]*sessionFiles{}}
}

// reserve takes n bytes of the Edge's memory for files; false when they are not available.
func (s *copyStore) reserve(n int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reserveLocked(n)
}

func (s *copyStore) reserveLocked(n int) bool {
	if n < 0 || s.used+n > s.max {
		return false
	}
	s.used += n
	return true
}

func (s *copyStore) release(n int) {
	s.mu.Lock()
	s.used -= n
	s.mu.Unlock()
}

// reservation is memory taken bit by bit for one copy, by a goroutine that may outlive the
// conversion.
type reservation struct {
	store  *copyStore
	mu     sync.Mutex
	n      int
	closed bool
}

func (r *reservation) grow(n int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || !r.store.reserve(n) {
		return false
	}
	r.n += n
	return true
}

// close stops the growth and returns what was taken, which now belongs to the caller.
func (r *reservation) close() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	return r.n
}

// sessionLocked returns the files of session id, making the entry.
func (s *copyStore) sessionLocked(id string) *sessionFiles {
	f := s.sessions[id]
	if f == nil {
		f = &sessionFiles{version: 1, changed: make(chan struct{})}
		s.sessions[id] = f
	}
	return f
}

func (f *sessionFiles) touch() {
	f.version++
	close(f.changed)
	f.changed = make(chan struct{})
}

// offer adds a file with its content, whose len(data) bytes the caller has reserved: they
// belong to the store from here on, also when it is refused.
func (s *copyStore) offer(session string, in copyInfo, data []byte) {
	s.add(session, &copyFile{copyInfo: in, state: copyOffered, data: data, reserved: len(data)})
}

// refuse adds a file that cannot be had, with the reason.
func (s *copyStore) refuse(session string, in copyInfo, reason string) {
	s.add(session, &copyFile{copyInfo: in, state: copyRefused, reason: reason})
}

func (s *copyStore) add(session string, f *copyFile) {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails (crypto/rand)
	f.id = hex.EncodeToString(b[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	sf := s.sessionLocked(session)
	if len(sf.files) >= maxSessionFiles {
		// The oldest goes, but not one the user is waiting for.
		i := slices.IndexFunc(sf.files, func(o *copyFile) bool { return o.state == copyOffered || o.state == copyRefused })
		if i < 0 {
			s.used -= f.reserved
			return
		}
		s.removeLocked(sf, i)
	}
	sf.files = append(sf.files, f)
	sf.touch()
}

func (s *copyStore) removeLocked(sf *sessionFiles, i int) {
	s.clearLocked(sf.files[i])
	sf.files = slices.Delete(sf.files, i, i+1)
}

// clearLocked forgets the content of f and stops what runs for it.
func (s *copyStore) clearLocked(f *copyFile) {
	if f.cancel != nil {
		f.cancel()
	}
	if f.expiry != nil {
		f.expiry.Stop()
	}
	s.used -= f.reserved
	f.data, f.pdf, f.ticket, f.reserved, f.cancel, f.expiry = nil, nil, "", 0, nil, nil
}

func (s *copyStore) findLocked(session, id string) (*sessionFiles, int) {
	sf := s.sessions[session]
	if sf == nil {
		return nil, -1
	}
	return sf, slices.IndexFunc(sf.files, func(f *copyFile) bool { return f.id == id })
}

// drop forgets a session.
func (s *copyStore) drop(session string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sf := s.sessions[session]
	if sf == nil {
		return
	}
	for _, f := range sf.files {
		s.clearLocked(f)
	}
	sf.files = nil
	delete(s.sessions, session)
	close(sf.changed)
}

// dismiss removes one file at the user's request.
func (s *copyStore) dismiss(session, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sf, i := s.findLocked(session, id); i >= 0 {
		s.removeLocked(sf, i)
		sf.touch()
	}
}

// list returns the files of a session and their version, waiting until it differs from seen or
// ctx ends.
func (s *copyStore) list(ctx context.Context, session string, seen uint64) (uint64, []fileView) {
	s.mu.Lock()
	sf := s.sessionLocked(session)
	if sf.version == seen {
		ch := sf.changed
		s.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
		}
		s.mu.Lock()
		// The session may have ended meanwhile: do not make it again.
		if s.sessions[session] != sf {
			s.mu.Unlock()
			return seen, nil
		}
	}
	defer s.mu.Unlock()
	out := make([]fileView, 0, len(sf.files))
	for _, f := range sf.files {
		out = append(out, fileView{ID: f.id, Name: f.Name, Host: f.Host, Size: f.Size, State: f.state, Reason: f.reason, Ticket: f.ticket})
	}
	return sf.version, out
}

// begin moves an offered file to converting. It returns its content and a context that ends
// when the file is dropped.
func (s *copyStore) begin(session, id string) (context.Context, []byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sf, i := s.findLocked(session, id)
	if i < 0 || sf.files[i].state != copyOffered {
		return nil, nil, false
	}
	f := sf.files[i]
	ctx, cancel := context.WithCancel(context.Background())
	f.state, f.cancel = copyConverting, cancel
	sf.touch()
	return ctx, f.data, true
}

// finish ends a conversion: with a copy, whose size the caller has reserved, the file is ready
// for the ticket's lifetime; without one it is refused for reason. expired is called when
// nobody fetched the copy in time. It returns false when the file is gone.
func (s *copyStore) finish(session, id string, pdf []byte, reserved int, reason string, expired func(copyInfo)) (copyInfo, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sf, i := s.findLocked(session, id)
	if i < 0 || sf.files[i].state != copyConverting {
		s.used -= reserved
		return copyInfo{}, false
	}
	f := sf.files[i]
	s.clearLocked(f)
	f.reserved = reserved
	if reason != "" {
		f.state, f.reason = copyRefused, reason
		sf.touch()
		return f.copyInfo, true
	}
	var b [32]byte
	_, _ = rand.Read(b[:]) // never fails (crypto/rand)
	f.state, f.pdf, f.ticket = copyReady, pdf, hex.EncodeToString(b[:])
	f.expiry = time.AfterFunc(s.ttl, func() {
		s.mu.Lock()
		sf, i := s.findLocked(session, id)
		if i < 0 || sf.files[i] != f || f.state != copyReady {
			s.mu.Unlock()
			return
		}
		s.clearLocked(f)
		f.state, f.reason = copyRefused, copyExpired
		sf.touch()
		s.mu.Unlock()
		expired(f.copyInfo)
	})
	sf.touch()
	return f.copyInfo, true
}

// take redeems a ticket of session: the copy is handed out once and forgotten.
func (s *copyStore) take(session, ticket string) (copyInfo, []byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sf := s.sessions[session]
	if sf == nil || ticket == "" {
		return copyInfo{}, nil, false
	}
	for i, f := range sf.files {
		if f.state == copyReady && subtle.ConstantTimeCompare([]byte(f.ticket), []byte(ticket)) == 1 {
			in, pdf := f.copyInfo, f.pdf
			s.removeLocked(sf, i)
			sf.touch()
			return in, pdf, true
		}
	}
	return copyInfo{}, nil, false
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
