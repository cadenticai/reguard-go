package reguard

// The visitors API (reguard 0.9): what Reguard knows about a visitor, by the id on its verdict,
// and the event feed, for polling instead of receiving webhooks (see VerifyWebhook).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"reguard.site/reguard/internal/sign"
)

// apiReplyLimit caps how much of an answer from the API is read.
const apiReplyLimit = 32 << 20

// ClientOptions configure a Client. The zero value reads REGUARD_KEY (and REGUARD_COLLECTOR) from
// the environment.
type ClientOptions struct {
	// Key is your site key (rgk.…, from the dashboard). Default: $REGUARD_KEY. A Key that isn't a
	// site key fails NewClient; $REGUARD_KEY is checked only when a call needs it, so a typo there
	// never stops your app from starting. Without a usable key, every call returns an *APIError.
	Key string
	// Collector is where Reguard answers. Default: $REGUARD_COLLECTOR or https://api.reguard.site.
	Collector string
	// HTTPClient makes the calls, used as it is. Default: a client of its own.
	HTTPClient *http.Client
	// Timeout limits each call: 100ms to 2m, default 10s.
	Timeout time.Duration
}

// Client reads Reguard's visitors API with your site key. Create it with NewClient (Reguard.Visitor
// and Reguard.Events use one built from the middleware's options); it is safe for concurrent use.
type Client struct {
	key     string
	badKey  bool   // REGUARD_KEY isn't a site key: calls say so
	base    string // the collector, no trailing slash, no /_s
	client  *http.Client
	timeout time.Duration
}

// NewClient checks the options and creates a Client. A Key that isn't a site key, a Collector that
// isn't an http(s) URL and a Timeout out of range are each a *ConfigError. A key from REGUARD_KEY is
// checked when a call needs it, and no key at all is not an error either: calls then return an
// *APIError.
func NewClient(o ClientOptions) (*Client, error) {
	key := sign.TrimJS(o.Key)
	if p := parseSiteKey(key); key != "" && (p == nil || p.Site == "") {
		shape := keyShape(key) // never the secret
		if p != nil {
			shape = "a key from before v0.4, without a site id"
		}
		return nil, configErr("Key", CodeInvalidValue, "must be a site key, rgk.<site>.v<n>.… from your dashboard (got "+shape+")")
	}
	if o.Key == "" {
		key = sign.TrimJS(os.Getenv("REGUARD_KEY"))
	}
	if o.Collector != "" && !collectorRe.MatchString(o.Collector) {
		return nil, configErr("Collector", CodeInvalidValue, fmt.Sprintf("must be an http(s) URL (got %q)", o.Collector))
	}
	timeout, err := checkDuration(o.Timeout, 10*time.Second, 100*time.Millisecond, 2*time.Minute, "Timeout", false)
	if err != nil {
		return nil, err
	}
	c := newClient(key, collectorBase(o.Collector), o.HTTPClient, timeout)
	if p := parseSiteKey(key); key != "" && (p == nil || p.Site == "") {
		c.badKey = true
	}
	return c, nil
}

func newClient(key, base string, hc *http.Client, timeout time.Duration) *Client {
	if hc == nil {
		hc = &http.Client{}
	}
	return &Client{key: key, base: base, client: hc, timeout: timeout}
}

// APIError is how Client, Reguard.Visitor and Reguard.Events report a call that didn't work.
type APIError struct {
	// Status is the HTTP status the API answered with, or 400 for an id that isn't a visitor id
	// (refused without a request). It is 0 when there was no usable answer: no usable key, Reguard
	// off here, the API unreachable or slow, or an answer that can't be read (see Unwrap).
	Status int
	// Message says what went wrong: the API's own message when it sent one.
	Message string

	cause error
}

// Error is "reguard: " and the message.
func (e *APIError) Error() string { return "reguard: " + e.Message }

// Unwrap is what made a call fail without a usable answer (a network error, a timeout, an answer
// that isn't JSON), or nil.
func (e *APIError) Unwrap() error { return e.cause }

// errReguardOff is the answer of a Reguard passing everything through (no key, or not a site key).
func errReguardOff() error {
	return &APIError{Message: "reguard is off here: no valid REGUARD_KEY"}
}

// VisitorStatus is what Reguard knows about a visitor. Caught is false for clean visitors and
// unknown ids alike; what Reguard doesn't know is "" (or nil).
type VisitorStatus struct {
	// ID is the visitor's id (vis_…).
	ID string `json:"id"`
	// Caught: Reguard made a claim about it.
	Caught bool `json:"caught"`
	// Kind is "browser" or "cookieless".
	Kind string `json:"kind"`
	// Labels are the labels of its claims.
	Labels []Label `json:"labels"`
	// Stage is the highest stage it was caught at.
	Stage Stage `json:"stage"`
	// FirstSeen is when it was first seen (ISO 8601).
	FirstSeen string `json:"firstSeen"`
	// LastSeen is when it was last seen (ISO 8601).
	LastSeen string `json:"lastSeen"`
	// CaughtAt is when it was caught (ISO 8601).
	CaughtAt string `json:"caughtAt"`
	// UserAgent is its User-Agent.
	UserAgent string `json:"userAgent"`
	// FirstPage is the first page it was seen on.
	FirstPage string `json:"firstPage"`
	// Counts counts its catches, the requests answered for it and its returns.
	Counts VisitorCounts `json:"counts"`
	// Catches are the claims Reguard made about it.
	Catches []VisitorCatch `json:"catches"`
	// Returns are its later sessions without its cookies.
	Returns []VisitorReturn `json:"returns"`
	// LinkedTo are the caught visitors it was recognized as.
	LinkedTo []VisitorLink `json:"linkedTo"`
	// URL is the visitor on the dashboard.
	URL string `json:"url"`
}

// VisitorCounts counts what a visitor did and what was done about it.
type VisitorCounts struct {
	// Catches counts its catches.
	Catches int `json:"catches"`
	// Blocked counts the requests Reguard answered in the app's place.
	Blocked int `json:"blocked"`
	// WouldBlock counts the requests a dry run would have answered.
	WouldBlock int `json:"wouldBlock"`
	// Returns counts its returns.
	Returns int `json:"returns"`
}

// VisitorCatch is one claim Reguard made about a visitor, and when.
type VisitorCatch struct {
	// Rule is the claim's rule id.
	Rule string `json:"rule"`
	// Label is what the visit was doing.
	Label Label `json:"label"`
	// Stage is how far the rule is validated.
	Stage Stage `json:"stage"`
	// At is when (ISO 8601).
	At string `json:"at"`
	// Page is the page it was caught on.
	Page string `json:"page"`
	// Evidence is what the rule observed.
	Evidence []VisitorEvidence `json:"evidence"`
}

// VisitorEvidence is one observation behind a catch.
type VisitorEvidence struct {
	// Rule is what observed it.
	Rule string `json:"rule"`
	// Observed is the value as Reguard reported it (any JSON value).
	Observed any `json:"observed"`
}

// VisitorReturn is a caught visitor's later session without its cookies.
type VisitorReturn struct {
	// Visitor is the id of the session that came back.
	Visitor string `json:"visitor"`
	// Reason is what matched: "network_device" (the same network and device) or "device_id".
	Reason string `json:"reason"`
	// At is when (ISO 8601).
	At string `json:"at"`
	// GapSeconds is the time since the caught visitor's last page load (nil when unknown).
	GapSeconds *int `json:"gapSeconds"`
	// CookieCleared: it came back while its session cookie should still have been there, so the
	// cookie was cleared or blocked.
	CookieCleared bool `json:"cookieCleared"`
	// UserAgent is the returning session's User-Agent.
	UserAgent string `json:"userAgent"`
	// Page is the page it came back on.
	Page string `json:"page"`
}

// VisitorLink is the caught visitor a visitor was recognized as.
type VisitorLink struct {
	// Visitor is the caught visitor's id.
	Visitor string `json:"visitor"`
	// Reason is what matched: "network_device" or "device_id".
	Reason string `json:"reason"`
	// At is when (ISO 8601).
	At string `json:"at"`
	// GapSeconds is the time since the caught visitor's last page load (nil when unknown).
	GapSeconds *int `json:"gapSeconds"`
	// CookieCleared: the caught visitor's session cookie was cleared or blocked.
	CookieCleared bool `json:"cookieCleared"`
}

// The event types (Event.Type, EventsQuery.Types).
const (
	// EventVisitorCaught: Reguard caught a visitor (Data.Visitor).
	EventVisitorCaught = "visitor.caught"
	// EventVisitorEscalated: a caught visitor reached a higher stage (Data.Visitor,
	// Data.PreviousStage).
	EventVisitorEscalated = "visitor.escalated"
	// EventVisitorReturned: a caught visitor came back without its cookies (Data.Visitor,
	// Data.Returned).
	EventVisitorReturned = "visitor.returned"
	// EventPing: the dashboard's test message, sent to webhooks only (Data.Message).
	EventPing = "ping"
)

// Event is something that happened to one of your visitors: a webhook delivery (VerifyWebhook) or
// an entry in the event feed (Client.Events).
type Event struct {
	// ID is "evt_…", unique: a delivery retried after a failure carries the same one.
	ID string `json:"id"`
	// Type is one of EventVisitorCaught, EventVisitorEscalated, EventVisitorReturned and EventPing.
	Type string `json:"type"`
	// Created is when it happened, in Unix seconds.
	Created int64 `json:"created"`
	// Site is your site's id.
	Site string `json:"site"`
	// Data is what it carries.
	Data EventData `json:"data"`
}

// EventData is what an event carries; which fields depends on its type.
type EventData struct {
	// Visitor is the visitor, as Client.Visitor would describe it.
	Visitor *VisitorStatus `json:"visitor,omitempty"`
	// PreviousStage is, for visitor.escalated, the stage before.
	PreviousStage *string `json:"previousStage,omitempty"`
	// Returned is, for visitor.returned, the session that came back.
	Returned *VisitorReturn `json:"returned,omitempty"`
	// Message is, for ping, the dashboard's test message.
	Message string `json:"message,omitempty"`
}

// EventsQuery chooses a page of the event feed. The zero value is the first page.
type EventsQuery struct {
	// After is the last event already handled: the previous page's Next ("" for the start).
	After string
	// Limit is the most events to return (0: the API's default, 50; at most 100).
	Limit int
	// Types narrows the feed to these event types (nil: all).
	Types []string
}

// EventsPage is a page of the event feed.
type EventsPage struct {
	// Events are oldest first.
	Events []Event `json:"events"`
	// Next is what to pass as EventsQuery.After next time ("" until there is an event).
	Next string `json:"next"`
	// HasMore: more events are waiting, so ask again now.
	HasMore bool `json:"hasMore"`
}

// Visitor is what Reguard knows about a visitor, by the id on its verdict (Verdict.Visitor) or in
// a webhook event. An id that isn't a visitor id is an *APIError with Status 400, without a
// request; other failures are *APIErrors too.
func (c *Client) Visitor(ctx context.Context, id string) (*VisitorStatus, error) {
	if visitorIDOf(id) == "" {
		return nil, &APIError{Status: http.StatusBadRequest, Message: "not a visitor id: they look like vis_ followed by 22 characters"}
	}
	var body struct {
		Visitor *VisitorStatus `json:"visitor"`
	}
	if err := c.get(ctx, "/v1/visitors/"+id, &body); err != nil {
		return nil, err
	}
	if body.Visitor == nil {
		return nil, &APIError{Message: "Reguard's API answered without a visitor"}
	}
	return body.Visitor, nil
}

// Events is a page of the event feed, oldest first, for polling instead of receiving webhooks:
// pass the page's Next as After the next time, and ask again at once while HasMore. Failures are
// *APIErrors.
func (c *Client) Events(ctx context.Context, q EventsQuery) (*EventsPage, error) {
	var params []string
	if q.After != "" {
		params = append(params, "after="+formEncode(q.After))
	}
	if q.Limit != 0 {
		params = append(params, "limit="+strconv.Itoa(q.Limit))
	}
	if len(q.Types) > 0 {
		params = append(params, "type="+formEncode(strings.Join(q.Types, ",")))
	}
	path := "/v1/events"
	if len(params) > 0 {
		path += "?" + strings.Join(params, "&")
	}
	page := &EventsPage{}
	if err := c.get(ctx, path, page); err != nil {
		return nil, err
	}
	return page, nil
}

// get calls the API and reads its JSON answer into out.
func (c *Client) get(ctx context.Context, path string, out any) error {
	if c == nil || c.key == "" {
		return &APIError{Message: "no site key: set Key or REGUARD_KEY"}
	}
	if c.badKey {
		return &APIError{Message: "REGUARD_KEY isn't a site key (rgk.<site>.v<n>.…)."}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	callCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(callCtx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return &APIError{Message: "can't reach Reguard's API: " + err.Error(), cause: err}
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("Accept", "application/json")
	res, err := c.client.Do(req)
	if err != nil {
		msg := "can't reach Reguard's API: " + err.Error()
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			msg = fmt.Sprintf("Reguard's API didn't answer within %v", c.timeout)
		}
		return &APIError{Message: msg, cause: err}
	}
	defer res.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(res.Body, apiReplyLimit))
	if res.StatusCode < 200 || res.StatusCode > 299 {
		var answer struct {
			Error any `json:"error"`
		}
		msg := ""
		if readErr == nil && json.Unmarshal(body, &answer) == nil {
			msg, _ = answer.Error.(string)
		}
		if msg == "" {
			msg = "Reguard's API answered " + strconv.Itoa(res.StatusCode)
		}
		return &APIError{Status: res.StatusCode, Message: msg}
	}
	if readErr != nil {
		return &APIError{Message: "couldn't read Reguard's API's answer: " + readErr.Error(), cause: readErr}
	}
	if err := decodeJSON(body, out); err != nil {
		return &APIError{Message: "Reguard's API answered with something that isn't JSON: " + err.Error(), cause: err}
	}
	return nil
}

// decodeJSON reads JSON into v and, like the Node SDK, takes what Reguard sends: a field of an
// unexpected type is left as it was instead of failing the whole answer.
func decodeJSON(data []byte, v any) error {
	err := json.Unmarshal(data, v)
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		return nil
	}
	return err
}

// formEncode encodes a query value as URLSearchParams does (application/x-www-form-urlencoded):
// letters, digits and *-._ stay, a space is +, every other byte is %XX.
func formEncode(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '*', c == '-', c == '.', c == '_':
			b.WriteByte(c)
		case c == ' ':
			b.WriteByte('+')
		default:
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		}
	}
	return b.String()
}

// Visitor is Client.Visitor with the middleware's key, collector, HTTP client and timeout. Without
// a key (everything passing through) it is an *APIError with Status 0.
func (rg *Reguard) Visitor(ctx context.Context, id string) (*VisitorStatus, error) {
	if rg == nil || rg.api == nil {
		return nil, errReguardOff()
	}
	return rg.api.Visitor(ctx, id)
}

// Events is Client.Events with the middleware's key, collector, HTTP client and timeout. Without a
// key (everything passing through) it is an *APIError with Status 0.
func (rg *Reguard) Events(ctx context.Context, q EventsQuery) (*EventsPage, error) {
	if rg == nil || rg.api == nil {
		return nil, errReguardOff()
	}
	return rg.api.Events(ctx, q)
}
