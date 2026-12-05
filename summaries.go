package reguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Request summaries: after each response, a short description of the request goes into a queue
// (keyed hashes and coarse shapes, never values), sent to Reguard in batches in the background.

type serverEvent struct {
	Sid      string            `json:"sid,omitempty"`
	At       int64             `json:"at"`
	Method   string            `json:"method"`
	URL      string            `json:"url"`
	Item     string            `json:"item,omitempty"`
	Traits   *pathTraitsT      `json:"traits,omitempty"`
	Status   int               `json:"status"`
	Headers  map[string]string `json:"headers"`
	Client   eventClient       `json:"client"`
	Visitor  string            `json:"visitor,omitempty"`
	Exchange *exchangeDesc     `json:"exchange,omitempty"`
	// Pace: Reguard answered (or in a dry run would have) for going faster than a person.
	Pace PaceKind `json:"pace,omitempty"`
	// Decision: what Reguard decided, or in a dry run would have.
	Decision *eventDecision `json:"decision,omitempty"`
	// Internal: the request came from your own network (no public address): never paced.
	Internal bool `json:"internal,omitempty"`
}

type eventDecision struct {
	Reason Reason `json:"reason"`
	DryRun bool   `json:"dryRun"`
}

// eventClient describes the client from its headers. Header order isn't included: net/http
// doesn't keep it.
type eventClient struct {
	UA             string  `json:"ua"`
	Accept         string  `json:"accept"`
	AcceptLanguage string  `json:"acceptLanguage"`
	SecFetchMode   *string `json:"secFetchMode,omitempty"`
	SecFetchSite   *string `json:"secFetchSite,omitempty"`
	SecFetchDest   *string `json:"secFetchDest,omitempty"`
	SecChUa        *string `json:"secChUa,omitempty"`
	HasCookie      bool    `json:"hasCookie"`
	HasReferer     bool    `json:"hasReferer"`
	HTTPVersion    string  `json:"httpVersion"`
	Secure         *bool   `json:"secure,omitempty"`
}

type serverBatch struct {
	Site    string        `json:"site"`
	Collect collectReport `json:"collect"`
	Events  []serverEvent `json:"events"`
}

const (
	maxQueue        = 5000
	batchSize       = 500
	pushedTTL       = 10 * 60_000
	maxPushed       = 50_000
	replyLimit      = 1 << 20
	exchangeBodyCap = 65_536
	// urgentEvery: a tool's request sends the queue at once at most this often (milliseconds).
	urgentEvery = 500
)

func optionalHeader(r *http.Request, name string) *string {
	if v, ok := header(r, name); ok {
		return &v
	}
	return nil
}

// record queues the summary of a finished request, answered with status.
func (rg *Reguard) record(rw *responseWriter, status int) {
	r := rw.req
	cookies := cookieHeader(r)
	sid, _ := cookieValue(cookies, sessionCookie)
	url := rw.target
	path := pathOf(url)
	secure := secureRequest(r)
	// A tool at work: a client that isn't a browser, or asks for what only tools ask for.
	tool := watchworthy(watchInput{browserHeaders: requestBrowserHeaders(r, secure), Path: path, Status: status})
	if sid == "" && rw.decision == nil {
		// Requests without a session can only be grouped by the visitor's address: with addresses
		// "off" there is nothing to group them by, so they are not sent at all.
		if !rg.watchSessionless || rg.collect.Addresses == "off" || !tool {
			return
		}
	}
	// Without a session the collector groups requests per visitor: a keyed hash of the address
	// (none at all when the site keeps addresses to itself).
	visitor := ""
	if sid == "" && rw.addr.address != "" && rg.collect.Addresses != "off" {
		visitor = visitorHash(rg.secret, rw.addr.address)
	}
	contentType := rw.w.Header().Get("Content-Type")
	requestBytes := r.ContentLength
	if requestBytes <= 0 {
		requestBytes, _ = strconv.ParseInt(headerValue(r, "content-length"), 10, 64)
		if requestBytes < 0 {
			requestBytes = 0
		}
	}
	get := func(n string) (string, bool) { return header(r, n) }
	var exchange *exchangeDesc
	if !isSpeculative(get) && isApiLike(url, contentType, requestBytes) {
		bodyText := ""
		if rw.body != nil {
			bodyText = sliceUTF16(validUTF8(rw.body.buf), exchangeBodyCap)
		}
		exchange = describeExchange(rg.hash16, exchangeInput{
			Method:              r.Method,
			URL:                 url,
			RequestContentType:  headerValue(r, "content-type"),
			RequestBody:         bodyText,
			RequestBytes:        requestBytes,
			Status:              status,
			ResponseContentType: contentType,
			ResponseBytes:       rw.bytes,
		})
		switch rg.collect.Pages {
		case "hashed":
			exchange.Endpoint = "~" + rg.hash16("endpoint:"+exchange.Endpoint)
		case "off":
			exchange.Endpoint = ""
			exchange.Item = ""
		}
	}
	picked := map[string]string{}
	for _, n := range []string{"rsc", "next-router-prefetch", "sec-purpose", "purpose"} {
		if v, ok := header(r, n); ok {
			picked[n] = v
		}
	}
	e := serverEvent{
		Sid:     sid,
		At:      rw.started,
		Method:  r.Method,
		Status:  status,
		Headers: picked,
		Client: eventClient{
			UA:             headerValue(r, "user-agent"),
			Accept:         headerValue(r, "accept"),
			AcceptLanguage: headerValue(r, "accept-language"),
			SecFetchMode:   optionalHeader(r, "sec-fetch-mode"),
			SecFetchSite:   optionalHeader(r, "sec-fetch-site"),
			SecFetchDest:   optionalHeader(r, "sec-fetch-dest"),
			SecChUa:        optionalHeader(r, "sec-ch-ua"),
			HasCookie:      cookies != "",
			HasReferer:     headerValue(r, "referer") != "",
			HTTPVersion:    fmt.Sprintf("%d.%d", r.ProtoMajor, r.ProtoMinor),
			Secure:         secure,
		},
		Visitor:  visitor,
		Exchange: exchange,
		Pace:     rw.pace,
		Internal: rw.addr.internal,
	}
	if d := rw.decision; d != nil {
		e.Decision = &eventDecision{Reason: d.Reason, DryRun: d.DryRun}
	}
	switch rg.collect.Pages {
	case "masked":
		e.URL = privateUrl(url)
	default:
		rsc, _ := header(r, "rsc")
		t := pathTraits(url, rsc == "1")
		e.Traits = &t
	}
	if rg.collect.Pages != "off" {
		e.Item = rg.hash16("path:" + path)
	}
	rg.mu.Lock()
	if len(rg.queue) >= maxQueue {
		rg.mu.Unlock()
		return
	}
	rg.queue = append(rg.queue, e)
	// A decision (going faster than a person, a block) or a tool's request (a session lifted into a
	// script, a scanner): Reguard judges now, not at the next tick; at most twice a second. The
	// background sender sends it, never this request.
	now := nowMs()
	urgent := rw.decision != nil || (tool && now-rg.lastUrgent >= urgentEvery)
	if urgent {
		rg.lastUrgent = now
	}
	rg.mu.Unlock()
	if urgent {
		rg.flushSoon()
	}
}

// flushSoon asks the background sender to send now.
func (rg *Reguard) flushSoon() {
	if rg.kick == nil {
		return
	}
	select {
	case rg.kick <- struct{}{}:
	default:
	}
}

// loop sends summaries in the background (on a tick, or at once after a decision or a tool's
// request) and, in a dry run, logs once a minute what Reguard would have answered.
func (rg *Reguard) loop(dry bool) {
	defer close(rg.done)
	var flushTick, dryTick <-chan time.Time
	if rg.forward {
		t := time.NewTicker(rg.flushInterval)
		defer t.Stop()
		flushTick = t.C
	}
	if dry {
		t := time.NewTicker(rg.dryInterval)
		defer t.Stop()
		dryTick = t.C
	}
	for {
		select {
		case <-rg.stop:
			return
		case <-dryTick:
			rg.logDryRun()
			continue
		case <-flushTick:
		case <-rg.kick:
		}
		rg.mu.Lock()
		pending := len(rg.queue) > 0
		rg.mu.Unlock()
		if pending {
			rg.flushLocked(context.Background())
		}
	}
}

// logDryRun logs the dry run's decisions since the last time, one line for all of them.
func (rg *Reguard) logDryRun() {
	rg.mu.Lock()
	total := 0
	var parts []string
	for _, r := range blockReasons {
		if n := rg.dryCounts[r]; n > 0 {
			total += n
			parts = append(parts, fmt.Sprintf("%s %d", r, n))
		}
	}
	rg.dryCounts = map[Reason]int{}
	rg.mu.Unlock()
	if total > 0 {
		plural := "s"
		if total == 1 {
			plural = ""
		}
		rg.log.info(fmt.Sprintf("dry run: would have answered %d request%s in the last minute (%s)", total, plural, strings.Join(parts, ", ")))
	}
}

// Flush sends queued summaries now (it waits for a send already under way).
func (rg *Reguard) Flush(ctx context.Context) error {
	if rg == nil || !rg.enabled {
		return nil
	}
	rg.flushLocked(ctx)
	return ctx.Err()
}

// Close stops the background sender and sends what's queued. Call it on shutdown, after the
// server has stopped taking requests (srv.Shutdown).
func (rg *Reguard) Close(ctx context.Context) error {
	if rg == nil || !rg.enabled {
		return nil
	}
	if rg.stop != nil {
		rg.stopOnce.Do(func() { close(rg.stop) })
		select {
		case <-rg.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return rg.Flush(ctx)
}

func (rg *Reguard) flushLocked(ctx context.Context) {
	defer func() {
		if p := recover(); p != nil {
			rg.onError(fmt.Errorf("reguard: %v", p))
		}
	}()
	rg.flushMu.Lock()
	defer rg.flushMu.Unlock()
	for {
		rg.mu.Lock()
		if len(rg.queue) == 0 {
			rg.mu.Unlock()
			return
		}
		// Not while paused for the plan's limit, or waiting after the key was rejected.
		if !rg.health.canSend() {
			rg.queue = nil
			rg.mu.Unlock()
			return
		}
		n := len(rg.queue)
		if n > batchSize {
			n = batchSize
		}
		events := make([]serverEvent, n)
		copy(events, rg.queue[:n])
		rg.queue = append([]serverEvent(nil), rg.queue[n:]...)
		rg.mu.Unlock()
		if ctx.Err() != nil {
			return
		}
		if !rg.send(ctx, events) {
			return
		}
	}
}

// send posts one batch; false when Reguard refused summaries (and the queue was dropped). What it
// sees is the health that Require's fail-open follows: 2xx ok; 429 paused for an hour; 401/403
// rejected, retried after 5 minutes; 5xx, timeouts and network errors failing; any other 4xx is
// logged once and changes nothing.
func (rg *Reguard) send(ctx context.Context, events []serverEvent) bool {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(serverBatch{Site: rg.site, Collect: rg.collect.report(), Events: events}); err != nil {
		rg.onError(err)
		return true
	}
	sendCtx, cancel := context.WithTimeout(ctx, rg.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(sendCtx, http.MethodPost, rg.collector+"/_s/v1/server", &buf)
	if err != nil {
		rg.onError(err)
		return true
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+rg.key)
	res, err := rg.client.Do(req)
	if err != nil {
		if ctx.Err() == nil { // not the caller giving up (Flush, Close): Reguard didn't answer
			reason := err.Error()
			if errors.Is(err, context.DeadlineExceeded) {
				reason = fmt.Sprintf("no answer within %v", rg.timeout)
			}
			rg.health.failing(reason)
		}
		rg.onError(err) // dropped: summaries are best-effort and must never back up the app
		return true
	}
	defer res.Body.Close()
	switch code := res.StatusCode; {
	case code == http.StatusTooManyRequests:
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, replyLimit))
		rg.health.paused()
		rg.dropQueue()
		rg.onError(errors.New("collector answered 429 to /v1/server (monthly usage limit): summaries paused for an hour"))
		return false
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, replyLimit))
		rg.health.rejected(code)
		rg.dropQueue()
		rg.onError(fmt.Errorf("collector answered %d to /v1/server: the site key was rejected", code))
		return false
	case code >= 500:
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, replyLimit))
		rg.health.failing(fmt.Sprintf("HTTP %d", code))
		rg.onError(fmt.Errorf("collector answered %d to /v1/server", code))
		return true
	case code < 200 || code > 299:
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, replyLimit))
		rg.log.once("server-"+strconv.Itoa(code), slog.LevelError, fmt.Sprintf("Reguard refused a batch of summaries (HTTP %d): please report this with your reguard version", code))
		rg.onError(fmt.Errorf("collector answered %d to /v1/server", code))
		return true
	}
	rg.health.ok()
	reply, err := io.ReadAll(io.LimitReader(res.Body, replyLimit))
	if err == nil {
		rg.absorb(reply)
	}
	return true
}

func (rg *Reguard) dropQueue() {
	rg.mu.Lock()
	rg.queue = nil
	rg.mu.Unlock()
}

// absorb keeps the sessions and visitors the collector flagged in its reply to a batch, so
// blocking can act without the browser (no script, dropped cookies, a lifted verdict). Each entry
// may name the visitor (vid, collector 0.9): kept only when it looks like a visitor id.
func (rg *Reguard) absorb(reply []byte) {
	var body struct {
		Flagged *struct {
			Sessions []json.RawMessage `json:"sessions"`
			Visitors []json.RawMessage `json:"visitors"`
		} `json:"flagged"`
	}
	if json.Unmarshal(reply, &body) != nil || body.Flagged == nil {
		return
	}
	until := nowMs() + pushedTTL
	add := func(entries []json.RawMessage, idField, prefix string) map[string]pushedEntry {
		out := map[string]pushedEntry{}
		for _, raw := range entries {
			var x map[string]json.RawMessage
			if json.Unmarshal(raw, &x) != nil {
				continue
			}
			var id string
			if json.Unmarshal(x[idField], &id) != nil {
				continue
			}
			claims, ok := parseClaims(x["claims"])
			if !ok {
				continue
			}
			var vid any
			_ = json.Unmarshal(x["vid"], &vid) // absent: nil, no visitor
			out[prefix+id] = pushedEntry{claims: claims, until: until, vid: visitorIDOf(vid)}
		}
		return out
	}
	sessions := add(body.Flagged.Sessions, "sid", "s:")
	visitors := add(body.Flagged.Visitors, "visitor", "v:")
	now := nowMs()
	rg.mu.Lock()
	defer rg.mu.Unlock()
	for _, m := range []map[string]pushedEntry{sessions, visitors} {
		for k, e := range m {
			rg.pushed[k] = e
		}
	}
	if len(rg.pushed) > maxPushed {
		for k, e := range rg.pushed {
			if e.until < now {
				delete(rg.pushed, k)
			}
		}
	}
}

// parseClaims accepts an array whose every element has string rule, label and stage.
func parseClaims(raw json.RawMessage) ([]Claim, bool) {
	var list []map[string]any
	if len(raw) == 0 || json.Unmarshal(raw, &list) != nil || list == nil {
		return nil, false
	}
	claims := make([]Claim, 0, len(list))
	for _, c := range list {
		rule, ok1 := c["rule"].(string)
		label, ok2 := c["label"].(string)
		stage, ok3 := c["stage"].(string)
		if c == nil || !ok1 || !ok2 || !ok3 {
			return nil, false
		}
		claims = append(claims, Claim{Rule: rule, Label: Label(label), Stage: Stage(stage)})
	}
	return claims, true
}
