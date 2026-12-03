package reguard

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
)

// responseWriter sits between your handler and the real ResponseWriter: it drops SourceMap headers
// (with source maps denied), adds the script tag after <head> in HTML pages, notes the status and
// the bytes sent, and runs what has to happen as the headers go out (a page's grace for
// Block.Require, a pace token for a page). Flush, Hijack, CloseNotify and http.ResponseController
// keep working through it.
type responseWriter struct {
	w       http.ResponseWriter
	rg      *Reguard
	req     *http.Request
	target  string
	started int64
	addr    resolvedAddress

	status      int
	wroteHeader bool
	committed   bool // the real WriteHeader has been called
	hijacked    bool
	bytes       int64

	track    bool
	body     *bodyCapture
	pace     PaceKind
	decision *Decision

	stripMaps    bool
	injectWanted bool
	mode         int
	held         []byte
	tag          []byte

	onHeaders   []func(status int, contentType string)
	afterFinish []func(status int)
}

const (
	modeUndecided = iota
	modeSniff     // no Content-Type yet: hold the start of the body, then type it the way net/http would
	modeScan      // an HTML page: hold its start until </head> shows whether the tag is there
	modePass
)

// scanLimit: pages with no </head> in their first 64 KB pass through untouched.
const scanLimit = 64 * 1024

// sniffLen is how much of a body net/http looks at to guess its type.
const sniffLen = 512

var (
	htmlTypeRe = regexp.MustCompile(`^` + jsSpace + `*text/html`)
	utf16Re    = regexp.MustCompile(`charset` + jsSpace + `*=` + jsSpace + `*"?utf-16`)
)

func (rw *responseWriter) Header() http.Header { return rw.w.Header() }

// Unwrap lets http.ResponseController reach the real writer.
func (rw *responseWriter) Unwrap() http.ResponseWriter { return rw.w }

func (rw *responseWriter) WriteHeader(code int) {
	if rw.hijacked || rw.wroteHeader {
		return
	}
	if code >= 100 && code <= 199 && code != http.StatusSwitchingProtocols {
		rw.w.WriteHeader(code) // informational (103 Early Hints): passes straight through
		return
	}
	rw.wroteHeader = true
	rw.status = code
	h := rw.w.Header()
	if rw.stripMaps {
		for k := range h {
			if strings.EqualFold(k, "SourceMap") || strings.EqualFold(k, "X-SourceMap") {
				delete(h, k)
			}
		}
	}
	if (rw.injectWanted || len(rw.onHeaders) > 0) && rw.needsSniff(code) {
		rw.mode = modeSniff
		return
	}
	rw.commit()
}

// needsSniff: net/http types a body from its first bytes when the handler set no Content-Type
// (html/template and plain Write do this); to know whether it is a page, do the same first.
func (rw *responseWriter) needsSniff(code int) bool {
	h := rw.w.Header()
	if _, haveType := h["Content-Type"]; haveType {
		return false
	}
	if h.Get("Transfer-Encoding") != "" || rw.req.Method == http.MethodHead {
		return false
	}
	return code != http.StatusNoContent && code != http.StatusNotModified && (code < 100 || code > 199)
}

// commit decides about the tag, opens the grace and sends the real headers.
func (rw *responseWriter) commit() {
	if rw.committed {
		return
	}
	rw.committed = true
	h := rw.w.Header()
	rw.decide()
	for _, f := range rw.onHeaders {
		func() {
			defer func() { _ = recover() }() // never into the app's response
			f(rw.status, h.Get("Content-Type"))
		}()
	}
	rw.w.WriteHeader(rw.status)
}

func (rw *responseWriter) decide() {
	if rw.mode != modeUndecided && rw.mode != modeSniff {
		return
	}
	h := rw.w.Header()
	ct := asciiLower(h.Get("Content-Type"))
	html := rw.injectWanted &&
		htmlTypeRe.MatchString(ct) &&
		!utf16Re.MatchString(ct) &&
		h.Get("Content-Encoding") == "" &&
		h.Get("Content-Range") == "" &&
		rw.req.Method != http.MethodHead &&
		rw.status != http.StatusNoContent && rw.status != http.StatusPartialContent && rw.status != http.StatusNotModified
	if !html {
		rw.mode = modePass
		return
	}
	rw.mode = modeScan
	for k := range h {
		if strings.EqualFold(k, "Content-Length") {
			delete(h, k)
		}
	}
	// A page whose Content-Security-Policy allows scripts by nonce gets the tag with that nonce.
	rw.tag = []byte(renderScriptTag(rw.rg.tags, cspNonce(strings.Join(h.Values("Content-Security-Policy"), ", "))))
}

// endSniff types the held start of the body like net/http, then sends it on its way.
func (rw *responseWriter) endSniff() error {
	data := rw.held
	rw.held = nil
	if len(data) > 0 {
		rw.w.Header().Set("Content-Type", http.DetectContentType(data))
	}
	rw.mode = modeUndecided
	rw.commit()
	if len(data) == 0 {
		return nil
	}
	return rw.process(data)
}

func (rw *responseWriter) Write(b []byte) (int, error) {
	if rw.hijacked {
		return 0, http.ErrHijacked
	}
	if !rw.wroteHeader {
		rw.WriteHeader(http.StatusOK)
	}
	if rw.mode == modeSniff {
		rw.held = append(rw.held, b...)
		if len(rw.held) < sniffLen {
			return len(b), nil
		}
		if err := rw.endSniff(); err != nil {
			return 0, err
		}
		return len(b), nil
	}
	if rw.mode != modeScan {
		n, err := rw.w.Write(b)
		rw.bytes += int64(n)
		return n, err
	}
	if err := rw.process(b); err != nil {
		return 0, err
	}
	return len(b), nil
}

// process sends body bytes once the headers are decided.
func (rw *responseWriter) process(b []byte) error {
	if rw.mode != modeScan {
		return rw.out(b)
	}
	rw.held = append(rw.held, b...)
	if out := rw.release(false); out != nil {
		return rw.out(out)
	}
	return nil
}

func (rw *responseWriter) out(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	n, err := rw.w.Write(b)
	rw.bytes += int64(n)
	return err
}

// release returns the held bytes with the tag added, or nil while </head> may still arrive.
// It works on bytes (ASCII-insensitive), so any ASCII-compatible charset passes through intact.
func (rw *responseWriter) release(final bool) []byte {
	buf := rw.held
	lower := asciiLowerBytes(buf)
	headClose := headCloseIndex(lower)
	if headClose == -1 && !final && len(buf) < scanLimit {
		return nil
	}
	rw.mode = modePass
	rw.held = nil
	head := lower
	if headClose != -1 {
		head = lower[:headClose]
	}
	if bytes.Contains(head, []byte("/_s/sdk")) || bytes.Contains(head, []byte("re-detect.js")) {
		return buf
	}
	at := headClose
	if start, end := findHeadOpen(lower); start != -1 && (headClose == -1 || start < headClose) {
		at = end
	}
	if at == -1 {
		return buf
	}
	tag := rw.tag
	out := make([]byte, 0, len(buf)+len(tag))
	out = append(out, buf[:at]...)
	out = append(out, tag...)
	return append(out, buf[at:]...)
}

// asciiLowerBytes lower-cases A-Z only, keeping every byte (and offset) of any charset.
func asciiLowerBytes(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// findHeadOpen finds the first <head> or <head ...> tag in lower-cased bytes, like the regular
// expression /<head(?:\s[^>]*)?>/i over the page read as Latin-1.
func findHeadOpen(lower []byte) (int, int) {
	from := 0
	for {
		i := bytes.Index(lower[from:], []byte("<head"))
		if i == -1 {
			return -1, -1
		}
		i += from
		j := i + len("<head")
		if j < len(lower) {
			switch c := lower[j]; {
			case c == '>':
				return i, j + 1
			case c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r' || c == ' ' || c == 0xa0:
				if k := bytes.IndexByte(lower[j:], '>'); k != -1 {
					return i, j + k + 1
				}
			}
		}
		from = i + 1
	}
}

// finish sends whatever is still held once the handler has returned.
func (rw *responseWriter) finish() {
	if rw.hijacked {
		return
	}
	if rw.mode == modeSniff {
		_ = rw.endSniff()
	}
	if !rw.committed {
		rw.commit()
	}
	if rw.mode == modeScan {
		_ = rw.out(rw.release(true))
	}
}

// Flush sends what can be sent: a page still waiting for </head> stays held.
func (rw *responseWriter) Flush() { _ = rw.FlushError() }

// FlushError is Flush for http.ResponseController.
func (rw *responseWriter) FlushError() error {
	if rw.hijacked {
		return http.ErrHijacked
	}
	if !rw.wroteHeader {
		rw.WriteHeader(http.StatusOK)
	}
	if rw.mode == modeSniff {
		if err := rw.endSniff(); err != nil {
			return err
		}
	}
	if rw.mode == modeScan && len(rw.held) > 0 {
		return nil
	}
	return http.NewResponseController(rw.w).Flush()
}

// Hijack hands the connection over (WebSockets); Reguard then leaves the request alone.
func (rw *responseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(rw.w).Hijack()
	if err == nil {
		rw.hijacked = true
	}
	return conn, brw, err
}

// CloseNotify tells streaming handlers (gin's c.Stream, for one) that the client went away: it is
// the real writer's when it has one, else it fires when the request's context ends.
// (http.CloseNotifier is deprecated, but frameworks still call it.)
func (rw *responseWriter) CloseNotify() <-chan bool {
	if cn, ok := rw.w.(http.CloseNotifier); ok {
		return cn.CloseNotify()
	}
	ch := make(chan bool, 1)
	context.AfterFunc(rw.req.Context(), func() { ch <- true })
	return ch
}

// bodyCapture keeps the first 64 KB of what your handler reads from the request body, for the
// summary's parameter shapes. Nothing is read that the handler didn't read.
type bodyCapture struct {
	rc  io.ReadCloser
	buf []byte
}

const bodyLimit = 64 * 1024

func (b *bodyCapture) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	if n > 0 && len(b.buf) < bodyLimit {
		room := bodyLimit - len(b.buf)
		if n < room {
			room = n
		}
		b.buf = append(b.buf, p[:room]...)
	}
	return n, err
}

func (b *bodyCapture) Close() error { return b.rc.Close() }

func (rw *responseWriter) captureBody() {
	r := rw.req
	if r.Body == nil || r.Body == http.NoBody {
		return
	}
	rw.body = &bodyCapture{rc: r.Body}
	r.Body = rw.body
}

// headCloseIndex finds "</head" followed by HTML whitespace or ">", so "</header>" never counts.
func headCloseIndex(lower []byte) int {
	for from := 0; ; {
		i := bytes.Index(lower[from:], []byte("</head"))
		if i == -1 {
			return -1
		}
		i += from
		if j := i + len("</head"); j < len(lower) {
			switch lower[j] {
			case '\t', '\n', '\f', '\r', ' ', '>':
				return i
			}
		}
		from = i + 1
	}
}
