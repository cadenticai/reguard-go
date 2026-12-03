package reguard

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Cookies the browser script keeps on your domain: the page session and its signed verdict.
const (
	sessionCookie = "_s"
	verdictCookie = "_sv"
)

// verdictTTL is how long the collector signs verdicts for, in milliseconds.
const verdictTTL = 10 * 60_000

// Claim is one conclusion Reguard reached about a visit.
type Claim struct {
	// Rule is the claim's rule id, e.g. "extraction.claim.injected_api_collection".
	Rule string `json:"rule"`
	// Label is what the visit was doing, e.g. "unauthorized_extraction" or "automated_exploration".
	Label string `json:"label"`
	// Stage is "candidate" (not yet validated), "alert" (validated for review) or "enforce"
	// (validated for restriction).
	Stage string `json:"stage"`
}

// Verdict is what Reguard concluded about the visitor's page session, signed with your site key
// and verified on your server. Read it with FromRequest.
type Verdict struct {
	V       int     `json:"v"`
	Sid     string  `json:"sid"`
	Site    string  `json:"site"`
	Outcome string  `json:"outcome"`
	Claims  []Claim `json:"claims"`
	// Exp is when the signature expires, in Unix milliseconds.
	Exp int64 `json:"exp"`
}

var stageRank = map[string]int{"candidate": 0, "alert": 1, "enforce": 2}

// Flagged reports whether the verdict carries a claim for one of labels (none: any label) at
// minStage or above ("" means "candidate", which includes claims not yet validated). It is safe to
// call on a nil Verdict, which is never flagged.
func (v *Verdict) Flagged(labels []string, minStage string) bool {
	if v == nil {
		return false
	}
	if minStage == "" {
		minStage = "candidate"
	}
	least, ok := stageRank[minStage]
	if !ok {
		return false
	}
	for _, c := range v.Claims {
		rank, ok := stageRank[c.Stage]
		if !ok || rank < least {
			continue
		}
		if len(labels) == 0 {
			return true
		}
		for _, l := range labels {
			if l == c.Label {
				return true
			}
		}
	}
	return false
}

// IsFlagged reports whether the verdict carries any claim. Safe on a nil Verdict.
func (v *Verdict) IsFlagged() bool { return v.Flagged(nil, "") }

type contextKey struct{}

// FromContext returns the verified verdict the middleware put on a request's context, or nil when
// the visitor has none (no script yet, a forged or expired verdict, another session's).
func FromContext(ctx context.Context) *Verdict {
	if ctx == nil {
		return nil
	}
	v, _ := ctx.Value(contextKey{}).(*Verdict)
	return v
}

// FromRequest returns the verified verdict for this request, or nil. See FromContext.
func FromRequest(r *http.Request) *Verdict {
	if r == nil {
		return nil
	}
	return FromContext(r.Context())
}

// ParsedSiteKey is a site key read apart: `rgk.<site>.v<version>.<secret>`.
type parsedSiteKey struct {
	Site    string
	Version int
	Secret  string
}

var (
	wordDashRe  = regexp.MustCompile(`^[\w-]+$`)
	keyVersion  = regexp.MustCompile(`^v(\d+)$`)
	sidCookieRe = regexp.MustCompile(`^[\w-]{1,64}$`)
)

// parseSiteKey reads a site key; bare secrets (keys from before v0.4) parse without a site. Nil
// when the value isn't a key.
func parseSiteKey(key string) *parsedSiteKey {
	k := strings.TrimSpace(key)
	if k == "" {
		return nil
	}
	if !strings.HasPrefix(k, "rgk.") {
		if wordDashRe.MatchString(k) {
			return &parsedSiteKey{Secret: k}
		}
		return nil
	}
	parts := strings.Split(k, ".")
	if len(parts) < 4 {
		return nil
	}
	secret := parts[len(parts)-1]
	version := keyVersion.FindStringSubmatch(parts[len(parts)-2])
	site := strings.Join(parts[1:len(parts)-2], ".")
	if version == nil || site == "" || !wordDashRe.MatchString(secret) {
		return nil
	}
	n, err := strconv.Atoi(version[1])
	if err != nil {
		return nil
	}
	return &parsedSiteKey{Site: site, Version: n, Secret: secret}
}

// cookieValue reads one cookie from a Cookie header, like the browser script and the Node SDK do.
func cookieValue(header, name string) (string, bool) {
	if header == "" {
		return "", false
	}
	for _, part := range strings.Split(header, ";") {
		i := strings.IndexByte(part, '=')
		if i > 0 && strings.TrimSpace(part[:i]) == name {
			return strings.TrimSpace(part[i+1:]), true
		}
	}
	return "", false
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func unb64url(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "=")); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

func mac(secret, s string) []byte {
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte(s))
	return h.Sum(nil)
}

// verifyVerdict returns the payload when the token is authentic, unexpired and for this site and
// (when the visitor has a session cookie) this session; otherwise nil. Never panics.
func verifyVerdict(secret, token, site, sid string, checkSid bool, nowMs int64) (out *Verdict) {
	defer func() {
		if recover() != nil {
			out = nil
		}
	}()
	if token == "" {
		return nil
	}
	parts := strings.Split(token, ".")
	if len(parts) < 3 || parts[0] != "v1" || parts[1] == "" || parts[2] == "" {
		return nil
	}
	sig, err := unb64url(parts[2])
	if err != nil || !hmac.Equal(sig, mac(secret, "v1."+parts[1])) {
		return nil
	}
	raw, err := unb64url(parts[1])
	if err != nil {
		return nil
	}
	var p struct {
		V       float64 `json:"v"`
		Sid     string  `json:"sid"`
		Site    string  `json:"site"`
		Outcome string  `json:"outcome"`
		Claims  []Claim `json:"claims"`
		Exp     float64 `json:"exp"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return nil
	}
	if p.V != 1 || p.Exp < float64(nowMs) {
		return nil
	}
	if p.Site != site || (checkSid && p.Sid != sid) {
		return nil
	}
	if p.Claims == nil {
		p.Claims = []Claim{}
	}
	return &Verdict{V: 1, Sid: p.Sid, Site: p.Site, Outcome: p.Outcome, Claims: p.Claims, Exp: int64(p.Exp)}
}

// pushedVerdict wraps claims the collector sent back to your server for a session or visitor.
func pushedVerdict(sid, site string, claims []Claim) *Verdict {
	outcome := "insufficient_evidence"
	if len(claims) > 0 {
		outcome = "review"
	}
	return &Verdict{V: 1, Sid: sid, Site: site, Outcome: outcome, Claims: claims, Exp: time.Now().UnixMilli() + 60_000}
}
