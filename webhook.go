package reguard

// Webhook signatures (reguard 0.9). Every delivery carries
//
//	Reguard-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<raw body>")>
//
// with one v1 per signing secret in use (two for a day after the secret is rotated).

import (
	"bytes"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"reguard.site/reguard/internal/sign"
)

// The ways a delivery can fail VerifyWebhook (WebhookError.Code), in the order they are checked.
const (
	// WebhookMissingSecret: no signing secret (none passed, and REGUARD_WEBHOOK_SECRET is empty).
	WebhookMissingSecret = "missing_secret"
	// WebhookMissingSignature: the request has no Reguard-Signature header.
	WebhookMissingSignature = "missing_signature"
	// WebhookMalformedSignature: the header isn't t=…,v1=….
	WebhookMalformedSignature = "malformed_signature"
	// WebhookExpired: it was signed further from now than the tolerance (a replay, or a clock
	// that's off).
	WebhookExpired = "expired"
	// WebhookBadSignature: no signature matches (another secret, or not the raw body).
	WebhookBadSignature = "bad_signature"
	// WebhookBadPayload: the signature matches, but the body isn't a Reguard event.
	WebhookBadPayload = "bad_payload"
)

// webhookTolerance is how far a delivery's timestamp may be from now by default.
const webhookTolerance = 5 * time.Minute

// WebhookError is why VerifyWebhook refused a delivery.
type WebhookError struct {
	// Code is one of WebhookMissingSecret, WebhookMissingSignature, WebhookMalformedSignature,
	// WebhookExpired, WebhookBadSignature and WebhookBadPayload.
	Code string
	// Message says what is wrong, and what to check.
	Message string
}

// Error is "reguard: " and the message.
func (e *WebhookError) Error() string { return "reguard: " + e.Message }

func webhookErr(code, message string) *WebhookError {
	return &WebhookError{Code: code, Message: message}
}

// WebhookOption changes how VerifyWebhook checks a delivery.
type WebhookOption func(*webhookOptions)

type webhookOptions struct {
	tolerance time.Duration
	now       time.Time
}

// WithTolerance sets how far a delivery's timestamp may be from now (default 5 minutes); 0 (or
// less) skips the time check.
func WithTolerance(d time.Duration) WebhookOption {
	return func(o *webhookOptions) { o.tolerance = d }
}

// WithNow sets the time to check deliveries against, e.g. in tests (default, and for the zero
// time: the clock).
func WithNow(t time.Time) WebhookOption {
	return func(o *webhookOptions) { o.now = t }
}

var (
	webhookTimeRe = regexp.MustCompile(`^\d{1,12}$`)
	webhookSigRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// parseWebhookSignature reads t and every v1 signature from a Reguard-Signature header, ignoring
// anything else; ok is false unless there is a t and at least one v1.
func parseWebhookSignature(header string) (t int64, sigs [][]byte, ok bool) {
	hasT := false
	for _, part := range strings.Split(header, ",") {
		i := strings.IndexByte(part, '=')
		if i < 1 {
			continue
		}
		k, v := sign.TrimJS(part[:i]), sign.TrimJS(part[i+1:])
		switch {
		case k == "t" && webhookTimeRe.MatchString(v):
			t, _ = strconv.ParseInt(v, 10, 64) // 12 digits at most: it fits
			hasT = true
		case k == "v1" && webhookSigRe.MatchString(v):
			sig, _ := hex.DecodeString(v) // checked: 64 hex digits
			sigs = append(sigs, sig)
		}
	}
	return t, sigs, hasT && len(sigs) > 0
}

// VerifyWebhook returns the event in a webhook delivery once its signature checks out. Pass the
// raw request body exactly as received (parsed and re-encoded JSON no longer matches), the
// Reguard-Signature header and the endpoint's signing secret ("" for $REGUARD_WEBHOOK_SECRET).
// Otherwise it returns a *WebhookError whose Code says why (WebhookMissingSecret, …).
//
// Deliveries signed more than 5 minutes from now are refused as replays (WithTolerance changes
// that). A delivery retried after a failure carries the same Event.ID: use it to handle each
// event once.
func VerifyWebhook(payload []byte, signature, secret string, opts ...WebhookOption) (*Event, error) {
	o := webhookOptions{tolerance: webhookTolerance}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	if secret == "" {
		secret = os.Getenv("REGUARD_WEBHOOK_SECRET")
	}
	if secret == "" {
		return nil, webhookErr(WebhookMissingSecret, "no webhook signing secret: pass it, or set REGUARD_WEBHOOK_SECRET")
	}
	if signature == "" {
		return nil, webhookErr(WebhookMissingSignature, "no Reguard-Signature header on this request")
	}
	t, sigs, ok := parseWebhookSignature(signature)
	if !ok {
		return nil, webhookErr(WebhookMalformedSignature, "the Reguard-Signature header isn't in the form t=…,v1=…")
	}
	if o.tolerance > 0 {
		now := o.now
		if now.IsZero() {
			now = time.Now()
		}
		if off := math.Abs(float64(now.Unix()) - float64(t)); off > o.tolerance.Seconds() {
			return nil, webhookErr(WebhookExpired, fmt.Sprintf("the delivery is signed %s s from now, more than the %s s allowed (a replay, or a clock that's off)",
				strconv.FormatFloat(off, 'f', -1, 64), strconv.FormatFloat(o.tolerance.Seconds(), 'f', -1, 64)))
		}
	}
	want := sign.WebhookMAC(secret, t, payload)
	matched := false
	for _, sig := range sigs {
		if hmac.Equal(sig, want) {
			matched = true
			break
		}
	}
	if !matched {
		return nil, webhookErr(WebhookBadSignature, "the signature doesn't match: check the signing secret, and pass the raw request body")
	}
	body := bytes.TrimPrefix(payload, []byte("\xef\xbb\xbf")) // a BOM, which the Node SDK's decoding drops
	if !json.Valid(body) {
		return nil, webhookErr(WebhookBadPayload, "the body isn't JSON (a Slack or Discord URL gets messages, not events)")
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(body, &fields) // not an object: no fields
	id, idOK := jsonString(fields["id"])
	typ, typeOK := jsonString(fields["type"])
	if !idOK || !typeOK {
		return nil, webhookErr(WebhookBadPayload, "the body isn't a Reguard event")
	}
	var e Event
	_ = decodeJSON(body, &e) // valid JSON: a field of an unexpected type is only left out
	e.ID, e.Type = id, typ   // exactly these keys (Go would also match "ID" or "Type")
	return &e, nil
}

// jsonString reads a JSON string value; false for anything else, null included.
func jsonString(raw json.RawMessage) (string, bool) {
	var s string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}
