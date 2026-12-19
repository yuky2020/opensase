package node

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/yuky2020/opensase/internal/isolation"
)

// Session limits.
const (
	DefaultIdleTimeout = 5 * time.Minute
	DefaultMaxLifetime = 30 * time.Minute
	DefaultWidth       = 1280
	DefaultHeight      = 720
)

// ErrNoSession is the error of an unknown, ended or foreign session.
var (
	ErrNoSession = errors.New("isolation: no such session")
	ErrFull      = errors.New("isolation: node at its session limit")
	ErrBusy      = errors.New("isolation: session already has a viewer")
)

// Session is one isolated browser opened from one ticket.
type Session struct {
	ID     string
	Tenant string
	Device string

	token   []byte // the viewer cookie's secret
	browser Browser
	created time.Time

	mu         sync.Mutex
	lastActive time.Time
	viewing    bool
}

// Browser returns the session's browser.
func (s *Session) Browser() Browser { return s.browser }

// Touch records viewer activity.
func (s *Session) Touch(now time.Time) {
	s.mu.Lock()
	s.lastActive = now
	s.mu.Unlock()
}

// AcquireViewer marks the session as viewed; only one viewer at a time. The returned func
// releases it.
func (s *Session) AcquireViewer() (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.viewing {
		return nil, ErrBusy
	}
	s.viewing = true
	return func() {
		s.mu.Lock()
		s.viewing = false
		s.mu.Unlock()
	}, nil
}

// ManagerConfig configures a Manager.
type ManagerConfig struct {
	Launcher    Launcher
	Verifier    *isolation.Verifier
	MaxSessions int
	IdleTimeout time.Duration
	MaxLifetime time.Duration
	Log         *slog.Logger
	Now         func() time.Time
}

// Manager owns the sessions of a node.
type Manager struct {
	cfg ManagerConfig

	mu       sync.Mutex
	sessions map[string]*Session
	starting int
}

// NewManager returns a Manager for cfg.
func NewManager(cfg ManagerConfig) (*Manager, error) {
	if cfg.Launcher == nil || cfg.Verifier == nil {
		return nil, errors.New("isolation: manager needs a launcher and a verifier")
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 8
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	if cfg.MaxLifetime <= 0 {
		cfg.MaxLifetime = DefaultMaxLifetime
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Manager{cfg: cfg, sessions: make(map[string]*Session)}, nil
}

// Open verifies an encoded ticket, starts a browser on its URL and returns the session and the
// secret the viewer must present.
func (m *Manager) Open(ctx context.Context, encoded string) (*Session, string, error) {
	t, err := m.cfg.Verifier.Verify(encoded, m.cfg.Now())
	if err != nil {
		return nil, "", err
	}
	m.mu.Lock()
	if len(m.sessions)+m.starting >= m.cfg.MaxSessions {
		m.mu.Unlock()
		return nil, "", ErrFull
	}
	m.starting++
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.starting--
		m.mu.Unlock()
	}()

	b, err := m.cfg.Launcher.Launch(ctx, LaunchOptions{URL: t.URL, Width: DefaultWidth, Height: DefaultHeight, ReadOnly: t.ReadOnly})
	if err != nil {
		return nil, "", err
	}
	id, token := randomString(16), make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		_ = b.Close()
		return nil, "", err
	}
	now := m.cfg.Now()
	s := &Session{ID: id, Tenant: t.Tenant, Device: t.Device, token: token, browser: b, created: now, lastActive: now}
	m.mu.Lock()
	m.sessions[id] = s
	m.mu.Unlock()
	go func() {
		<-b.Done()
		m.remove(id, "browser ended")
	}()
	// The URL can carry personal data in its path or query: log the host only.
	m.cfg.Log.Info("isolation session opened", "session", id, "tenant", t.Tenant, "device", t.Device, "host", hostOf(t.URL), "read_only", t.ReadOnly)
	return s, base64.RawURLEncoding.EncodeToString(token), nil
}

// Get returns the session id when secret is its viewer secret.
func (m *Manager) Get(id, secret string) (*Session, error) {
	m.mu.Lock()
	s, ok := m.sessions[id]
	m.mu.Unlock()
	if !ok {
		return nil, ErrNoSession
	}
	got, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil || subtle.ConstantTimeCompare(got, s.token) != 1 {
		return nil, ErrNoSession
	}
	return s, nil
}

// Close ends a session and discards its browser.
func (m *Manager) Close(id, why string) { m.remove(id, why) }

func (m *Manager) remove(id, why string) {
	m.mu.Lock()
	s, ok := m.sessions[id]
	delete(m.sessions, id)
	m.mu.Unlock()
	if !ok {
		return
	}
	_ = s.browser.Close()
	clear(s.token)
	m.cfg.Log.Info("isolation session closed", "session", id, "tenant", s.Tenant, "device", s.Device, "why", why,
		"lasted", m.cfg.Now().Sub(s.created).Round(time.Second))
}

// Count returns the number of open sessions.
func (m *Manager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}

// Reap closes sessions idle for longer than the idle timeout or older than the maximum
// lifetime.
func (m *Manager) Reap() {
	now := m.cfg.Now()
	var idle, old []string
	m.mu.Lock()
	for id, s := range m.sessions {
		s.mu.Lock()
		switch {
		case now.Sub(s.created) >= m.cfg.MaxLifetime:
			old = append(old, id)
		case !s.viewing && now.Sub(s.lastActive) >= m.cfg.IdleTimeout:
			idle = append(idle, id)
		}
		s.mu.Unlock()
	}
	m.mu.Unlock()
	for _, id := range idle {
		m.remove(id, "idle")
	}
	for _, id := range old {
		m.remove(id, "maximum lifetime")
	}
}

// Run reaps sessions until ctx ends, then closes them all.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			m.mu.Lock()
			ids := make([]string, 0, len(m.sessions))
			for id := range m.sessions {
				ids = append(ids, id)
			}
			m.mu.Unlock()
			for _, id := range ids {
				m.remove(id, "node stopping")
			}
			return
		case <-t.C:
			m.Reap()
		}
	}
}

func randomString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("isolation: crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
