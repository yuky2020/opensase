package node

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/yuky2020/opensase/internal/isolation"

	"github.com/coder/websocket"
)

//go:embed web
var webFS embed.FS

const (
	cookiePrefix = "osa_iso_"
	// maxInputRate is the most viewer messages a second a connection may send (pointer moves
	// included) before the node drops it.
	maxInputRate      = 250
	frameWriteTimeout = 10 * time.Second
)

// contentSecurityPolicy of the viewer: its own script and style, frames as blob: images, its
// own WebSocket, nothing else, and no framing by other sites.
const contentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src blob:; " +
	"connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// Server is the HTTP side of an isolation node.
type Server struct {
	m   *Manager
	log *slog.Logger
	mux *http.ServeMux
}

// NewServer returns the handler of the node for m.
func NewServer(m *Manager, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	s := &Server{m: m, log: log, mux: http.NewServeMux()}
	assets, _ := fs.Sub(webFS, "web")
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	s.mux.HandleFunc("GET /open", s.open)
	s.mux.Handle("GET /assets/", http.StripPrefix("/assets/", http.FileServerFS(assets)))
	s.mux.HandleFunc("GET /s/{id}/{$}", s.viewer)
	s.mux.HandleFunc("GET /s/{id}/ws", s.ws)
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", contentSecurityPolicy)
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), clipboard-read=(), clipboard-write=()")
	if r.TLS != nil {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
	s.mux.ServeHTTP(w, r)
}

// open turns a ticket into a session and sends the user to its viewer.
func (s *Server) open(w http.ResponseWriter, r *http.Request) {
	sess, secret, err := s.m.Open(r.Context(), r.URL.Query().Get("t"))
	switch {
	case errors.Is(err, ErrFull):
		plainPage(w, http.StatusServiceUnavailable, "All isolated browsers are in use. Try again in a few minutes.")
		return
	case errors.Is(err, isolation.ErrTicketMalformed), errors.Is(err, isolation.ErrTicketSignature), errors.Is(err, isolation.ErrTicketExpired),
		errors.Is(err, isolation.ErrTicketReplayed), errors.Is(err, isolation.ErrTicketURL):
		s.log.Info("isolation ticket refused", "err", err, "remote", r.RemoteAddr)
		plainPage(w, http.StatusForbidden, "This link is not valid any more. Open the site again to get a new one.")
		return
	case err != nil:
		s.log.Error("isolation browser did not start", "err", err)
		plainPage(w, http.StatusServiceUnavailable, "The isolated browser could not start. Try again in a few minutes.")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: cookiePrefix + sess.ID, Value: secret, Path: "/s/" + sess.ID + "/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
		MaxAge: int(s.m.cfg.MaxLifetime / time.Second),
	})
	http.Redirect(w, r, "/s/"+sess.ID+"/", http.StatusSeeOther)
}

func (s *Server) session(r *http.Request) (*Session, error) {
	id := r.PathValue("id")
	c, err := r.Cookie(cookiePrefix + id)
	if err != nil {
		return nil, ErrNoSession
	}
	return s.m.Get(id, c.Value)
}

func (s *Server) viewer(w http.ResponseWriter, r *http.Request) {
	if _, err := s.session(r); err != nil {
		plainPage(w, http.StatusNotFound, "This isolated browser session has ended.")
		return
	}
	b, err := webFS.ReadFile("web/viewer.html")
	if err != nil {
		http.Error(w, "viewer missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(b)
}

// ws streams frames to the viewer and applies its input. The cookie authenticates it; the
// WebSocket library refuses cross-origin upgrades.
func (s *Server) ws(w http.ResponseWriter, r *http.Request) {
	sess, err := s.session(r)
	if err != nil {
		http.Error(w, "no session", http.StatusNotFound)
		return
	}
	release, err := sess.AcquireViewer()
	if err != nil {
		http.Error(w, "session already open in another window", http.StatusConflict)
		return
	}
	defer release()
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	defer func() { _ = c.CloseNow() }()
	c.SetReadLimit(maxInputMessage)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	b := sess.Browser()
	go func() {
		defer cancel()
		for {
			select {
			case <-ctx.Done():
				return
			case <-b.Done():
				_ = c.Close(websocket.StatusNormalClosure, "session ended")
				return
			case loc := <-b.Locations():
				msg, _ := json.Marshal(struct {
					URL string `json:"url"`
				}{loc})
				if err := c.Write(ctx, websocket.MessageText, msg); err != nil {
					return
				}
			case f := <-b.Frames():
				wctx, wcancel := context.WithTimeout(ctx, frameWriteTimeout)
				err := c.Write(wctx, websocket.MessageBinary, f.JPEG)
				wcancel()
				if err != nil {
					return
				}
			}
		}
	}()

	width, height := int64(DefaultWidth), int64(DefaultHeight)
	window, count := time.Now(), 0
	for {
		typ, msg, err := c.Read(ctx)
		if err != nil {
			return
		}
		now := time.Now()
		if now.Sub(window) >= time.Second {
			window, count = now, 0
		}
		if count++; count > maxInputRate || typ != websocket.MessageText {
			_ = c.Close(websocket.StatusPolicyViolation, "input refused")
			return
		}
		in, err := ParseInput(msg, width, height)
		if err != nil {
			continue
		}
		sess.Touch(now)
		if in.Kind == "close" {
			s.m.Close(sess.ID, "closed by user")
			_ = c.Close(websocket.StatusNormalClosure, "closed")
			return
		}
		if in.Kind == "size" {
			width, height = in.Width, in.Height
		}
		ictx, icancel := context.WithTimeout(ctx, 5*time.Second)
		if err := b.Input(ictx, in); err != nil {
			s.log.Debug("isolation input", "session", sess.ID, "kind", in.Kind, "err", err)
		}
		icancel()
	}
}

// plainPage answers with a short plain page.
func plainPage(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write([]byte(msg + "\n"))
}

// hostOf returns the host of a URL, or "".
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}
