package edge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/yuky2020/opensase/internal/isolation/safecopy"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/dlp"
	"github.com/yuky2020/opensase/pkg/policy"
)

// Safe copies of downloads from isolated sites (ADR-0073), on both of their sides: the answers
// to the remote browser, where files are recognised, and the viewer's requests.

const (
	ruleSafeCopy    = "isolate:safe-copy"
	filesPoll       = 25 * time.Second
	maxCopyNameLen  = 80
	defaultCopyName = "document"
)

// --- the remote browser's side ---

// modifyResponse is the ReverseProxy hook of the inspected path. A read-only host (ADR-0057)
// gives no files, so no copies either.
func (w *webFlow) modifyResponse(resp *http.Response) error {
	if w.sess != nil && w.c.SafeCopies() && opensFile(resp) && w.readOnlyFor(resp.Request) == "" {
		return w.captureFile(resp)
	}
	return w.scanDownload(resp)
}

// opensFile reports whether resp answers a navigation with a file: a download, or a PDF or
// picture shown in place of a page. Chromium sends no Fetch Metadata over plain HTTP; there the
// Accept header of a navigation decides.
func opensFile(resp *http.Response) bool {
	r := resp.Request
	if r == nil || resp.StatusCode != http.StatusOK {
		return false
	}
	mode, dest := r.Header.Get("Sec-Fetch-Mode"), r.Header.Get("Sec-Fetch-Dest")
	if mode != "navigate" && (mode != "" || dest != "" || !strings.Contains(r.Header.Get("Accept"), "text/html")) {
		return false
	}
	return fileDownload(resp) || (r.Method != http.MethodHead && mediaType(resp, "image/"))
}

func mediaType(resp *http.Response, prefix string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type"))), prefix)
}

// captureFile reads the file in resp, applies the tenant's download rules to it and offers it
// to the user. The remote browser gets the answer it would get without safe copies, or the
// block page when a rule refuses the file.
func (w *webFlow) captureFile(resp *http.Response) error {
	store, id := w.e.copies, w.sess.id
	in := copyInfo{Name: copyName(resp), Host: w.host}
	// A picture or a page that merely fails to qualify is no news to the user; a download is.
	refuse := func(reason string) {
		if fileDownload(resp) {
			w.refuseCopy(in, reason)
		}
	}
	enc := resp.Header.Get("Content-Encoding")
	if resp.ContentLength > safecopy.MaxFile {
		refuse(copyTooLarge)
		return w.scanDownload(resp)
	}
	reserved := safecopy.MaxFile
	switch {
	case enc != "":
		reserved = safecopy.MaxFile + dlp.MaxExtract // as sent, and decoded
	case resp.ContentLength >= 0:
		reserved = int(resp.ContentLength)
	}
	if !store.reserve(reserved) {
		refuse(copyBusy)
		return w.scanDownload(resp)
	}
	defer func() { store.release(reserved) }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, safecopy.MaxFile+1))
	if err != nil {
		return err
	}
	if len(raw) > safecopy.MaxFile {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(raw), resp.Body), resp.Body}
		refuse(copyTooLarge)
		return w.scanDownload(resp)
	}
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	file, ok := dlp.Decode(enc, raw)
	if !ok || len(file) > safecopy.MaxFile {
		refuse(copyTooLarge)
		return w.scanDownload(resp)
	}
	in.Type, in.Size, in.SHA256 = safecopy.Sniff(file), int64(len(file)), sha256Hex(file)
	if in.Type == "" {
		refuse(copyUnsupported)
		return w.scanDownload(resp)
	}

	// The rules of scanDownload, on the decoded file and on pictures too. A file that the
	// scanner did not see is not offered, whatever blockUnscanned says.
	ctx := resp.Request.Context()
	if w.c.Malware().Downloads {
		sig, err := w.e.av.scan(ctx, file)
		if err != nil {
			w.e.log.Warn("malware scan failed; no safe copy", "host", w.host, "err", err)
			w.refuseCopy(in, copyUnscanned)
			return w.scanDownload(resp)
		}
		if sig != "" {
			w.record(policy.ActionBlock, "malware:"+sig)
			w.replaceDownload(resp, "malware:"+sig)
			return nil
		}
	}
	if rule, ok := w.runDLP(ctx, w.downloadChecks(), resp.Header, raw, len(raw) <= maxDLPScan); !ok {
		w.replaceDownload(resp, rule)
		return nil
	}
	if !store.reserve(len(file)) {
		refuse(copyBusy)
		return nil
	}
	store.offer(id, in, file)
	if !w.e.iso.live(id) {
		store.drop(id) // the session ended while the file was read
	}
	return nil
}

// refuseCopy tells the user why there is no copy of a file, and records it.
func (w *webFlow) refuseCopy(in copyInfo, reason string) {
	w.e.copies.refuse(w.sess.id, in, reason)
	if !w.e.iso.live(w.sess.id) {
		w.e.copies.drop(w.sess.id)
	}
	w.e.recordCopy(w.sess, in, reason)
}

// recordCopy writes the flow record of a file: what it was and what happened, not its name.
func (e *Edge) recordCopy(s *isoSession, in copyInfo, outcome string) {
	now := time.Now()
	act := policy.ActionBlock
	if outcome == copyDelivered {
		act = policy.ActionAllow
	}
	e.flows.add(api.FlowRecord{
		Start: now, End: now, Where: "isolation", DeviceID: s.deviceID,
		Flow:     policy.Flow{Protocol: "tcp", SrcIP: s.device.String(), Domain: in.Host},
		Decision: policy.Decision{Action: act, RuleID: ruleSafeCopy, Layer: LayerWeb, Log: true},
		File:     &api.FlowFile{SHA256: in.SHA256, Size: in.Size, Type: string(in.Type), Outcome: outcome},
	})
}

// copyName is the file name that resp suggests, cleaned for display: no path, no control or
// formatting characters (which could disguise the end of the name), at most 80 characters.
func copyName(resp *http.Response) string {
	name := ""
	if _, p, err := mime.ParseMediaType(resp.Header.Get("Content-Disposition")); err == nil {
		name = p["filename"]
	}
	if name == "" && resp.Request != nil && resp.Request.URL != nil {
		name = path.Base(resp.Request.URL.Path)
	}
	name = strings.ToValidUTF8(name, "")
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	name = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) || strings.ContainsRune(`<>:"|?*`, r) {
			return -1
		}
		return r
	}, name)
	if r := []rune(name); len(r) > maxCopyNameLen {
		ext := []rune(path.Ext(name))
		if len(ext) > 10 {
			ext = nil
		}
		name = string(r[:maxCopyNameLen-len(ext)]) + string(ext)
	}
	if name = strings.Trim(name, ". "); name == "" {
		return defaultCopyName
	}
	return name
}

// copyFileName is the name of the safe copy of the file called name.
func copyFileName(name string) string {
	base := strings.Trim(strings.TrimSuffix(name, path.Ext(name)), ". ")
	if base == "" {
		base = defaultCopyName
	}
	return base + ".pdf"
}

// --- the viewer's side ---

// serveIsolateFiles answers the viewer's requests about files, all POST with JSON:
//
//	files          {session, seen}   -> {version, files}, held until something changes
//	files/copy     {session, file}   -> 202: convert the file
//	files/dismiss  {session, file}   -> 204
//	files/take     {session, ticket} -> the safe copy, once
//
// A session that is not this device's on this site is not told apart from one that ended.
func (w *webFlow) serveIsolateFiles(rw http.ResponseWriter, r *http.Request, op string) {
	setViewerHeaders(rw.Header())
	var req struct {
		Session string `json:"session"`
		Seen    uint64 `json:"seen"`
		File    string `json:"file"`
		Ticket  string `json:"ticket"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(rw, r.Body, maxViewerBody)).Decode(&req); err != nil {
		rw.WriteHeader(http.StatusBadRequest)
		return
	}
	var s *isoSession
	if w.e.iso != nil && w.sess == nil && w.c.SafeCopies() { // never from inside a session
		s = w.e.iso.sessionOf(req.Session, w.d.id, w.host)
	}
	if s == nil {
		rw.WriteHeader(http.StatusNotFound)
		return
	}
	switch op {
	case "":
		ctx, cancel := context.WithTimeout(r.Context(), filesPoll)
		defer cancel()
		v, files := w.e.copies.list(ctx, s.id, req.Seen)
		if !w.e.iso.live(s.id) {
			w.e.copies.drop(s.id) // list makes the entry of a session
			rw.WriteHeader(http.StatusNotFound)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(struct {
			Version uint64     `json:"version"`
			Files   []fileView `json:"files"`
		}{v, files})
	case "copy":
		if !w.e.startCopy(s, req.File) { //nolint:contextcheck // outlives this request; ends with the file
			rw.WriteHeader(http.StatusConflict)
			return
		}
		rw.WriteHeader(http.StatusAccepted)
	case "dismiss":
		w.e.copies.dismiss(s.id, req.File)
		rw.WriteHeader(http.StatusNoContent)
	case "take":
		in, pdf, ok := w.e.copies.take(s.id, req.Ticket)
		if !ok {
			rw.WriteHeader(http.StatusNotFound)
			return
		}
		w.e.recordCopy(s, in, copyDelivered)
		h := rw.Header()
		h.Set("Content-Type", "application/pdf")
		h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": copyFileName(in.Name)}))
		h.Set("Content-Length", strconv.Itoa(len(pdf)))
		rw.WriteHeader(http.StatusOK)
		_, _ = rw.Write(pdf)
	default:
		rw.WriteHeader(http.StatusNotFound)
	}
}

// startCopy converts a file of session s in the background; false when the file is not there or
// the device already has a conversion running.
func (e *Edge) startCopy(s *isoSession, file string) bool {
	if !e.iso.lockConversion(s) {
		return false
	}
	ctx, data, ok := e.copies.begin(s.id, file)
	if !ok {
		e.iso.unlockConversion(s)
		return false
	}
	go func() {
		defer e.iso.unlockConversion(s)
		mem := &reservation{store: e.copies}
		pdf, st, err := e.iso.convert(ctx, data, mem.grow)
		reserved := mem.close()
		reason := ""
		switch {
		case errors.Is(err, errNoConverter):
			reason = copyBusy
		case err != nil || st == safecopy.StatusFailed:
			reason = copyFailed
		case st == safecopy.StatusTooLarge:
			reason = copyTooLarge
		case st == safecopy.StatusPassword:
			reason = copyPassword
		case st == safecopy.StatusUnsupported:
			reason = copyUnsupported
		}
		if reason != "" {
			e.copies.release(reserved)
			reserved = 0
		}
		in, ok := e.copies.finish(s.id, file, pdf, reserved, reason, func(in copyInfo) { e.recordCopy(s, in, copyExpired) })
		if ok && reason != "" {
			e.recordCopy(s, in, reason)
		}
	}()
	return true
}
