// Package reguardtest makes Reguard verdicts for your own tests: a visitor Reguard has flagged
// (or a clean one), without running a browser, so you can check how your app responds.
//
//	key := reguardtest.Key("shop") // pass it as reguard.Options{Key: key}
//	cookie, _ := reguardtest.Cookie(key, reguardtest.WithClaims(
//		reguardtest.Claim(reguard.LabelUnauthorizedExtraction, reguard.StageAlert)))
//	req := httptest.NewRequest("GET", "/api/items", nil)
//	req.Header.Set("Cookie", cookie)
//
// SignWebhook signs a webhook delivery, to test your webhook handler without Reguard.
//
// Never use a test key in production: it only signs verdicts your tests make up.
package reguardtest

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	"reguard.site/reguard"
	"reguard.site/reguard/internal/sign"
)

// DefaultSID is the page session Cookie uses unless WithSID says otherwise.
const DefaultSID = "test_session_0123456789"

// Key is a fresh, valid key for a made-up site ("test-site" when site is ""), with a random secret
// each call.
func Key(site string) string {
	if site == "" {
		site = "test-site"
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return "rgk." + site + ".v1." + sign.B64(b)
}

// Claim is one claim, as Reguard would make it: rule "test.claim.<label>", stage StageAlert when
// stage is "". For another rule, write a reguard.Claim yourself.
func Claim(label reguard.Label, stage reguard.Stage) reguard.Claim {
	if stage == "" {
		stage = reguard.StageAlert
	}
	return reguard.Claim{Rule: "test.claim." + string(label), Label: label, Stage: stage}
}

// Option changes the verdict Cookie makes.
type Option func(*cookie)

type cookie struct {
	claims   []reguard.Claim
	sid      string
	issuedAt time.Time
	visitor  string
}

// WithClaims puts claims on the verdict (none: a clean visitor).
func WithClaims(claims ...reguard.Claim) Option {
	return func(c *cookie) { c.claims = append(c.claims, claims...) }
}

// WithSID sets the page session (default DefaultSID).
func WithSID(sid string) Option { return func(c *cookie) { c.sid = sid } }

// IssuedAt sets when the verdict was issued (default now); it is valid for 10 minutes from then.
func IssuedAt(t time.Time) Option { return func(c *cookie) { c.issuedAt = t } }

// WithVisitor puts a visitor id on the verdict, as collectors from 0.9 do. reguard.Verdict.Visitor
// reads it when it is "vis_" and 22 characters, and anything else as no visitor. Default: none.
func WithVisitor(id string) Option { return func(c *cookie) { c.visitor = id } }

// Cookie is a Cookie header value ("_s=…; _sv=…") carrying a verdict signed with key: no claims
// for a clean visitor, claims for a flagged one. It is byte for byte what the Node and Python
// helpers make from the same key, session, claims, time and visitor.
func Cookie(key string, opts ...Option) (string, error) {
	parsed := sign.ParseSiteKey(key)
	if parsed == nil || parsed.Site == "" {
		return "", errors.New("reguardtest: Cookie needs an rgk.… key (Key makes one)")
	}
	c := cookie{sid: DefaultSID}
	for _, o := range opts {
		o(&c)
	}
	issued := c.issuedAt
	if issued.IsZero() {
		issued = time.Now()
	}
	claims := make([]sign.Claim, len(c.claims))
	for i, cl := range c.claims {
		claims[i] = sign.Claim{Rule: cl.Rule, Label: string(cl.Label), Stage: string(cl.Stage)}
	}
	return sign.TestCookie(parsed.Secret, parsed.Site, c.sid, claims, issued.UnixMilli(), c.visitor), nil
}

// SignWebhook is a Reguard-Signature header ("t=<unix seconds>,v1=<hex>") for payload, the exact
// body your test sends to your webhook handler, signed with secret at timestamp (the zero time
// means now). reguard.VerifyWebhook accepts it within 5 minutes of timestamp.
func SignWebhook(secret string, payload []byte, timestamp time.Time) string {
	if timestamp.IsZero() {
		timestamp = time.Now()
	}
	t := timestamp.Unix()
	return "t=" + strconv.FormatInt(t, 10) + ",v1=" + hex.EncodeToString(sign.WebhookMAC(secret, t, payload))
}
