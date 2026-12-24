package edge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/yuky2020/opensase/internal/isolation/safecopy"
	"github.com/yuky2020/opensase/pkg/api"
)

// Conversions for safe copies (ADR-0073): the Edge asks a node with the converter to turn a
// file into pictures, and builds the PDF from them itself.

const (
	maxNodeConversions = 2 // per node, as in the node agent
	maxEdgeConversions = 4 // each needs up to 90 MB for the page being encoded
	// The node's own limit plus the time to start and to send the last page.
	conversionTimeout = safecopy.Timeout + 15*time.Second
)

var errNoConverter = errors.New("isolation: no converter free")

// conversion is one file on its way through a node.
type conversion struct {
	node *isoNode
	data []byte
	grow func(int) bool
	done chan struct{} // closed when the caller gives up
	res  chan conversionResult
}

type conversionResult struct {
	status safecopy.Status
	pdf    []byte
	err    error
}

// convert has a node convert data and returns the safe copy. grow reserves memory for it.
func (h *isolationHub) convert(ctx context.Context, data []byte, grow func(int) bool) ([]byte, safecopy.Status, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, safecopy.StatusFailed, err
	}
	id := hex.EncodeToString(b[:])
	ctx, cancel := context.WithTimeout(ctx, h.convertTimeout)
	defer cancel()
	c := &conversion{data: data, grow: grow, done: make(chan struct{}), res: make(chan conversionResult, 1)}
	h.mu.Lock()
	if c.node = h.pickConverterLocked(); c.node == nil {
		h.mu.Unlock()
		return nil, safecopy.StatusFailed, errNoConverter
	}
	c.node.converting++
	h.converting++
	h.conversions[id] = c
	h.mu.Unlock()
	defer func() {
		close(c.done)
		h.mu.Lock()
		delete(h.conversions, id) // still there when the node never asked for the file
		c.node.converting--
		h.converting--
		h.mu.Unlock()
	}()
	if !c.node.send(api.IsolationCommand{Op: "convert", SessionID: id}) {
		return nil, safecopy.StatusFailed, errNoConverter
	}
	select {
	case r := <-c.res:
		return r.pdf, r.status, r.err
	case <-c.node.done:
		return nil, safecopy.StatusFailed, errors.New("isolation: node lost during a conversion")
	case <-ctx.Done():
		return nil, safecopy.StatusFailed, ctx.Err()
	}
}

func (h *isolationHub) pickConverterLocked() *isoNode {
	if h.converting >= maxEdgeConversions {
		return nil
	}
	var best *isoNode
	for _, n := range h.nodes {
		if n.attached && n.hello.Convert && n.converting < maxNodeConversions && (best == nil || n.converting < best.converting) {
			best = n
		}
	}
	return best
}

// serveConversion gives node n the file of conversion id, once, and reads the pages. The
// response stays open until the result is in: its Content-Length tells the node where the file
// ends.
func (h *isolationHub) serveConversion(n *isoNode, id string, w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	c := h.conversions[id]
	if c != nil && c.node == n {
		delete(h.conversions, id)
	} else {
		c = nil
	}
	h.mu.Unlock()
	if c == nil {
		http.Error(w, "no such conversion", http.StatusNotFound)
		return
	}
	rc := http.NewResponseController(w)
	deadline := time.Now().Add(h.convertTimeout)
	_ = rc.SetReadDeadline(deadline)
	_ = rc.SetWriteDeadline(deadline)
	// The caller may give up earlier, for example when the user closes the page.
	finished, watcher := make(chan struct{}), make(chan struct{})
	defer func() { close(finished); <-watcher }() // rc must not be used after the return
	go func() {
		defer close(watcher)
		select {
		case <-c.done:
			_ = rc.SetReadDeadline(time.Now())
			_ = rc.SetWriteDeadline(time.Now())
		case <-finished:
		}
	}()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(c.data)))
	w.WriteHeader(http.StatusOK)
	res := conversionResult{status: safecopy.StatusFailed}
	if _, err := w.Write(c.data); err != nil {
		res.err = err
	} else if err := rc.Flush(); err != nil {
		res.err = err
	} else {
		pdf := safecopy.PDF{Grow: c.grow}
		res.status, res.err = safecopy.Read(r.Body, pdf.AddPage)
		if res.err == nil && res.status == safecopy.StatusOK {
			if res.pdf, res.err = pdf.Bytes(); res.err != nil {
				res.status = safecopy.StatusFailed
			}
		}
	}
	if errors.Is(res.err, safecopy.ErrCopySize) {
		res.status, res.err = safecopy.StatusTooLarge, nil
	}
	if res.err != nil {
		h.log.Warn("safe copy failed", "node", n.id, "err", res.err)
	}
	c.res <- res
}
