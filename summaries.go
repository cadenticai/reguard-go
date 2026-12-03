package reguard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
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
	Pace     string            `json:"pace,omitempty"`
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
	refusedBackoff  = 5 * 60_000 // ms: the plan is over its monthly limit
	pushedTTL       = 10 * 60_000
	maxPushed       = 50_000
	batchTimeout    = 30 * time.Second
	replyLimit      = 1 << 20
	exchangeBodyCap = 65_536
)

func optionalHeader(r *http.Request, name string) *string {
	if v, ok := header(r, name); ok {
		return &v
	}
	return nil
}

// record queues the summary of a finished request.
func (rg *Reguard) record(rw *responseWriter) {
	r := rw.req
	cookies := cookieHeader(r)
	sid, _ := cookieValue(cookies, sessionCookie)
	url := rw.target
	path := pathOf(url)
	secure := secureRequest(r)
	status := rw.status
	if sid == "" && rw.pace == "" {
		// Requests without a session can only be grouped by the visitor's address: with addresses
		// "off" there is nothing to group them by, so they are not sent at all.
		if !rg.watchSessionless || rg.collect.Addresses == "off" {
			return
		}
		watch := watchworthy(watchInput{
			browserHeaders: browserHeaders{
				UserAgent:      headerValue(r, "user-agent"),
				AcceptLanguage: headerValue(r, "accept-language"),
				Accept:         headerValue(r, "accept"),
				SecFetchMode:   headerValue(r, "sec-fetch-mode"),
				SecChUa:        headerValue(r, "sec-ch-ua"),
				Secure:         secure,
			},
			Path:   path,
			Status: status,
		})
		if !watch {
			return
		}
	}
	address := addressOf(r)
	visitor := ""
	if sid == "" && address != "" && rg.collect.Addresses != "off" {
		visitor = visitorHash(rg.secret, address)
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
	rg.mu.Unlock()
	if rw.pace != "" {
		rg.flushSoon() // going faster than a person: Reguard judges now, not at the next tick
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

func (rg *Reguard) loop() {
	t := time.NewTicker(rg.flushInterval)
	defer t.Stop()
	defer close(rg.done)
	for {
		select {
		case <-rg.stop:
			return
		case <-t.C:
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

// Flush sends queued summaries now (it waits for a send already under way).
func (rg *Reguard) Flush(ctx context.Context) error {
	if rg == nil || rg.site == "" {
		return nil
	}
	rg.flushLocked(ctx)
	return ctx.Err()
}

// Close stops the background sender and sends what's queued (e.g. on shutdown).
func (rg *Reguard) Close(ctx context.Context) error {
	if rg == nil || rg.site == "" {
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
		if nowMs() < rg.refusedUntil {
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

// send posts one batch; false when Reguard refused summaries (and the queue was dropped).
func (rg *Reguard) send(ctx context.Context, events []serverEvent) bool {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(serverBatch{Site: rg.site, Collect: rg.collect.report(), Events: events}); err != nil {
		rg.onError(err)
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, batchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rg.collector+"/_s/v1/server", &buf)
	if err != nil {
		rg.onError(err)
		return true
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+rg.key)
	res, err := rg.client.Do(req)
	if err != nil {
		rg.onError(err) // dropped: summaries are best-effort and must never back up the app
		return true
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusTooManyRequests {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, replyLimit))
		rg.mu.Lock()
		rg.refusedUntil = nowMs() + refusedBackoff
		rg.queue = nil
		rg.mu.Unlock()
		rg.onError(fmt.Errorf("collector answered 429 to /v1/server (monthly usage limit): summaries paused for 5 minutes"))
		return false
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, replyLimit))
		rg.onError(fmt.Errorf("collector answered %d to /v1/server", res.StatusCode))
		return true
	}
	reply, err := io.ReadAll(io.LimitReader(res.Body, replyLimit))
	if err == nil {
		rg.absorb(reply)
	}
	return true
}

// absorb keeps the sessions and visitors the collector flagged in its reply to a batch, so
// blocking can act without the browser (no script, dropped cookies, a lifted verdict).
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
	add := func(entries []json.RawMessage, idField, prefix string) map[string][]Claim {
		out := map[string][]Claim{}
		for _, raw := range entries {
			var x map[string]json.RawMessage
			if json.Unmarshal(raw, &x) != nil {
				continue
			}
			var id string
			if json.Unmarshal(x[idField], &id) != nil {
				continue
			}
			if claims, ok := parseClaims(x["claims"]); ok {
				out[prefix+id] = claims
			}
		}
		return out
	}
	sessions := add(body.Flagged.Sessions, "sid", "s:")
	visitors := add(body.Flagged.Visitors, "visitor", "v:")
	now := nowMs()
	rg.mu.Lock()
	defer rg.mu.Unlock()
	for _, m := range []map[string][]Claim{sessions, visitors} {
		for k, claims := range m {
			rg.pushed[k] = pushedEntry{claims: claims, until: until}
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
		claims = append(claims, Claim{Rule: rule, Label: label, Stage: stage})
	}
	return claims, true
}
