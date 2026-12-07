package reguard

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"

	"reguard.site/reguard/internal/sign"
)

// Cookies the browser script keeps on your domain: the page session and its signed verdict.
const (
	sessionCookie = "_s"
	verdictCookie = "_sv"
)

// verdictTTL is how long the collector signs verdicts for, in milliseconds.
const verdictTTL = sign.VerdictTTL

// Stage is how far a claim's rule is validated.
type Stage string

// The stages, lowest first.
const (
	// StageCandidate: a rule still on trial (not yet validated to a precision floor).
	StageCandidate Stage = "candidate"
	// StageAlert: validated for review.
	StageAlert Stage = "alert"
	// StageEnforce: validated for restriction.
	StageEnforce Stage = "enforce"
)

var stages = []Stage{StageCandidate, StageAlert, StageEnforce}

var stageRank = map[Stage]int{StageCandidate: 0, StageAlert: 1, StageEnforce: 2}

// Label is what a visit was doing.
type Label string

// The labels.
const (
	LabelReverseEngineering     Label = "reverse_engineering"
	LabelAutomatedExploration   Label = "automated_exploration"
	LabelUnauthorizedExtraction Label = "unauthorized_extraction"
)

var labels = []Label{LabelReverseEngineering, LabelAutomatedExploration, LabelUnauthorizedExtraction}

// Claim is one conclusion Reguard reached about a visit.
type Claim struct {
	// Rule is the claim's rule id, e.g. "extraction.claim.injected_api_collection".
	Rule  string `json:"rule"`
	Label Label  `json:"label"`
	Stage Stage  `json:"stage"`
}

// VerdictSource is where a verdict's claims came from.
type VerdictSource string

// The verdict sources.
const (
	// SourceBrowser: the visitor's browser (a signed cookie).
	SourceBrowser VerdictSource = "browser"
	// SourceServer: claims Reguard pushed to your server in reply to its summaries only.
	SourceServer VerdictSource = "server"
	// SourceBoth: the browser's verdict with pushed claims added.
	SourceBoth VerdictSource = "both"
)

// Verdict is what Reguard concluded about the visitor's page session, signed with your site key
// and verified on your server (or pushed to it). Read it with FromRequest.
type Verdict struct {
	V       int     `json:"v"`
	Sid     string  `json:"sid"`
	Site    string  `json:"site"`
	Outcome string  `json:"outcome"`
	Claims  []Claim `json:"claims"`
	// Exp is when the signature expires, in Unix milliseconds.
	Exp int64 `json:"exp"`
	// Visitor is Reguard's id for the visitor ("vis_" and 22 characters; "" from collectors before
	// 0.9, and for anything else): stable across its page loads and signed with the rest. Look it
	// up with Reguard.Visitor (or Client.Visitor), or match it to webhook events. (The signed
	// payload calls it "vid"; verifyVerdict reads that with a struct of its own.)
	Visitor string `json:"visitor,omitempty"`
	// Source is where the claims came from.
	Source VerdictSource `json:"source,omitempty"`
}

// Flagged reports whether the verdict carries a claim for one of labels (empty: any label) at
// minStage or above ("" means StageCandidate, which includes rules still on trial; a stage it
// doesn't know ranks lowest). It is safe to call on a nil Verdict, which is never flagged.
func (v *Verdict) Flagged(labels []Label, minStage Stage) bool {
	if v == nil {
		return false
	}
	least := stageRank[minStage] // unknown or "": 0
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

// requestState is what the middleware puts on every request's context.
type requestState struct {
	verdict  *Verdict
	decision *Decision
	// contact is Block.Contact ("" for none), for DefaultBlockResponse: so a Block.Respond that
	// falls back to it with the request it was given offers the contact too.
	contact string
}

type contextKey struct{}

func withState(r *http.Request, v *Verdict, d *Decision, contact string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), contextKey{}, &requestState{verdict: v, decision: d, contact: contact}))
}

func stateOf(ctx context.Context) *requestState {
	if ctx == nil {
		return nil
	}
	s, _ := ctx.Value(contextKey{}).(*requestState)
	return s
}

// FromContext returns the verdict the middleware put on a request's context, or nil when the
// visitor has none (no script yet, a forged or expired verdict, another session's). The
// middleware sets it on every request, nil included.
func FromContext(ctx context.Context) *Verdict {
	if s := stateOf(ctx); s != nil {
		return s.verdict
	}
	return nil
}

// FromRequest returns the verdict for this request, or nil. See FromContext.
func FromRequest(r *http.Request) *Verdict {
	if r == nil {
		return nil
	}
	return FromContext(r.Context())
}

// DecisionFromContext returns what Reguard would have done with this request in a dry run
// (Block.DryRun, Block.DryRunReasons), or nil when it would have done nothing.
func DecisionFromContext(ctx context.Context) *Decision {
	if s := stateOf(ctx); s != nil {
		return s.decision
	}
	return nil
}

// DecisionFromRequest returns the dry-run decision for this request, or nil. See
// DecisionFromContext.
func DecisionFromRequest(r *http.Request) *Decision {
	if r == nil {
		return nil
	}
	return DecisionFromContext(r.Context())
}

// visitorIDRe is the shape of the visitor ids the collector issues: vis_ and 22 characters.
var visitorIDRe = regexp.MustCompile(`^vis_[\w-]{22}$`)

// visitorIDOf is v when it is a visitor id, else "": a verdict, a pushed flag or a caller naming
// anything else names no visitor (the Node SDK's visitorIdOf).
func visitorIDOf(v any) string {
	if s, ok := v.(string); ok && visitorIDRe.MatchString(s) {
		return s
	}
	return ""
}

// parseSiteKey reads a site key; bare secrets (keys from before v0.4) parse without a site. Nil
// when the value isn't a key.
func parseSiteKey(key string) *sign.SiteKey { return sign.ParseSiteKey(key) }

// cookieValue reads one cookie from a Cookie header, like the browser script and the Node SDK do.
func cookieValue(header, name string) (string, bool) {
	if header == "" {
		return "", false
	}
	for _, part := range strings.Split(header, ";") {
		i := strings.IndexByte(part, '=')
		if i > 0 && sign.TrimJS(part[:i]) == name {
			return sign.TrimJS(part[i+1:]), true
		}
	}
	return "", false
}

func b64url(b []byte) string { return sign.B64(b) }

func mac(secret, s string) []byte { return sign.MAC(secret, s) }

func unb64url(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "=")); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

// maxVerdictSignatures: the most signatures a verdict may carry; one with more is refused unread.
const maxVerdictSignatures = 4

// verifyVerdict returns the payload when the token is authentic, unexpired and for this site and
// (when the visitor has a session cookie) this session; otherwise nil. Never panics. A token carries
// one signature per key that may verify it (during a key rotation, the old key's and the new key's):
// any one matching secret will do.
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
	if len(parts) < 3 || len(parts) > 2+maxVerdictSignatures || parts[0] != "v1" || parts[1] == "" {
		return nil
	}
	want := mac(secret, "v1."+parts[1])
	signed := false
	for _, s := range parts[2:] {
		if s == "" {
			return nil
		}
		if sig, err := unb64url(s); err == nil && hmac.Equal(sig, want) {
			signed = true
		}
	}
	if !signed {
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
		Vid     any     `json:"vid"` // a visitor id from collector 0.9; anything else is no visitor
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
	return &Verdict{V: 1, Sid: p.Sid, Site: p.Site, Outcome: p.Outcome, Claims: p.Claims, Exp: int64(p.Exp), Visitor: visitorIDOf(p.Vid)}
}

// looksCurrent: a verdict cookie that didn't verify looks current (right site, this session, not
// expired). Then its signature is what failed, which means a wrong or rotated key, not a stale
// cookie.
func looksCurrent(site, cookies string, nowMs int64) bool {
	token, _ := cookieValue(cookies, verdictCookie)
	parts := strings.Split(token, ".")
	if len(parts) < 3 || len(parts) > 2+maxVerdictSignatures || parts[0] != "v1" {
		return false
	}
	body := strings.NewReplacer("-", "+", "_", "/").Replace(parts[1])
	if len(body)%4 == 0 {
		body = strings.TrimSuffix(strings.TrimSuffix(body, "="), "=")
	}
	raw, err := base64.RawStdEncoding.DecodeString(body)
	if err != nil {
		return false
	}
	var p map[string]json.RawMessage
	if json.Unmarshal(raw, &p) != nil {
		return false
	}
	var gotSite string
	if json.Unmarshal(p["site"], &gotSite) != nil || gotSite != site {
		return false
	}
	var exp float64
	if json.Unmarshal(p["exp"], &exp) != nil || exp <= float64(nowMs) {
		return false
	}
	sid, hasSid := cookieValue(cookies, sessionCookie)
	rawSid, present := p["sid"]
	if !hasSid {
		return !present
	}
	var gotSid string
	return present && json.Unmarshal(rawSid, &gotSid) == nil && gotSid == sid
}

// pushedVerdict wraps claims the collector sent back to your server for a session or visitor (no
// token: they arrived over its authenticated channel), with the visitor id it named ("" for none).
func pushedVerdict(sid, site string, claims []Claim, nowMs int64, vid string) *Verdict {
	outcome := "insufficient_evidence"
	if len(claims) > 0 {
		outcome = "review"
	}
	return &Verdict{V: 1, Sid: sid, Site: site, Outcome: outcome, Claims: claims, Exp: nowMs + 60_000, Visitor: vid, Source: SourceServer}
}

// mergeVerdicts adds the claims the collector pushed to the browser's verdict (deduplicated by
// rule, label and stage). The visitor is the first valid id: the browser verdict's, else the
// pushed one's.
func mergeVerdicts(browser, pushed *Verdict) *Verdict {
	if pushed == nil {
		return browser
	}
	if browser == nil {
		v := *pushed
		v.Source = SourceServer
		v.Visitor = visitorIDOf(v.Visitor)
		return &v
	}
	seen := map[Claim]bool{}
	claims := make([]Claim, 0, len(browser.Claims)+len(pushed.Claims))
	for _, c := range browser.Claims {
		seen[c] = true
		claims = append(claims, c)
	}
	for _, c := range pushed.Claims {
		if !seen[c] {
			claims = append(claims, c)
		}
	}
	v := *browser
	v.Claims = claims
	v.Source = SourceBoth
	if v.Visitor = visitorIDOf(browser.Visitor); v.Visitor == "" {
		v.Visitor = visitorIDOf(pushed.Visitor)
	}
	if len(claims) > 0 && v.Outcome == "insufficient_evidence" {
		v.Outcome = "review"
	}
	return &v
}
