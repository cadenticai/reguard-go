package reguard

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"reguard.site/reguard/internal/sign"
)

// Reason is why Reguard answered for the app (or, in a dry run, would have).
type Reason string

// The reasons.
const (
	// ReasonFlagged: the browser's verdict is flagged.
	ReasonFlagged Reason = "flagged"
	// ReasonFlaggedServer: only claims Reguard pushed to your server are flagged.
	ReasonFlaggedServer Reason = "flagged_server"
	// ReasonRequire: a Require route without a fresh verdict.
	ReasonRequire Reason = "require"
	// ReasonPace: over a pace limit.
	ReasonPace Reason = "pace"
)

var blockReasons = []Reason{ReasonFlagged, ReasonFlaggedServer, ReasonRequire, ReasonPace}

// PaceKind is which pace limit a request went over.
type PaceKind string

// The pace limits.
const (
	PaceDocument PaceKind = "document"
	PaceAPI      PaceKind = "api"
	PaceNotFound PaceKind = "notfound"
)

// Decision is why Reguard answered for the app, or in a dry run would have.
type Decision struct {
	Reason Reason `json:"reason"`
	// DryRun is true when this was only reported (Block.DryRun, Block.DryRunReasons): the app
	// answered.
	DryRun bool `json:"dryRun"`
	// Status is the status Reguard answers (or would answer) with.
	Status int `json:"status"`
	// RetryAfter is the Retry-After it sends, in seconds, when Status is 429 or 503.
	RetryAfter int `json:"retryAfter"`
	// Pace is which limit, for ReasonPace.
	Pace PaceKind `json:"pace,omitempty"`
	// Claims are the claims behind it (none for ReasonRequire and ReasonPace).
	Claims  []Claim  `json:"claims"`
	Verdict *Verdict `json:"verdict"`
	// Path is the request path, decoded.
	Path string `json:"path"`
	// ClientIP is the visitor's address as resolved (see Options.ClientIP).
	ClientIP string `json:"clientIp"`
}

var retryAfter = map[Reason]int{ReasonFlagged: 120, ReasonFlaggedServer: 120, ReasonRequire: 5, ReasonPace: 2}

var answerCodes = map[Reason]string{ReasonFlagged: "reguard.blocked", ReasonFlaggedServer: "reguard.blocked", ReasonRequire: "reguard.require", ReasonPace: "reguard.pace"}

// sendsRetryAfter: Retry-After only goes with a status that means "come back later" (429, 503); a
// block (403) has none.
func sendsRetryAfter(status int) bool {
	return status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable
}

// answerContext is what the default answer can say beyond the reason (the Node SDK's
// AnswerContext). Everything is optional ("" for none); anything unusable is left out.
type answerContext struct {
	// host is the host the visitor asked for (answerHost), shown at the top of the page.
	host string
	// visitor is the visitor's id, from the verdict: the reference a person sends the site's team,
	// who find it in the dashboard.
	visitor string
	// contact is Block.Contact: an email address or an http(s) link for a person blocked by
	// mistake.
	contact string
}

// pageStyle is the page's one style block. Its Content-Security-Policy allows exactly this block
// (by hash) and nothing else, so the page looks the same under any site's CSP, and it reads fine
// unstyled.
const pageStyle = `:root{--bg:#fff;--ink:#0d1117;--mute:#59616e;--line:#e6e9ee;--chip:#f4f6f8}@media (prefers-color-scheme:dark){:root{--bg:#0c0e12;--ink:#eef1f5;--mute:#9aa3b0;--line:#262b33;--chip:#161a20}}*{box-sizing:border-box}html{background:var(--bg)}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:40px 22px;color:var(--ink);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased}main{width:100%;max-width:31rem}.host{margin:0 0 22px;font:500 13px/1 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:var(--mute)}h1{margin:0;font-size:clamp(1.625rem,4.5vw,2rem);line-height:1.15;letter-spacing:-.02em;font-weight:650;text-wrap:balance}p{margin:12px 0 0;color:var(--mute)}a{color:var(--ink);text-underline-offset:3px}.who{margin-top:28px;padding-top:24px;border-top:1px solid var(--line)}.ref{display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px;margin-top:14px;font-size:14px}code{padding:7px 11px;border:1px solid var(--line);border-radius:8px;background:var(--chip);font:600 14px/1 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;letter-spacing:.02em;color:var(--ink);overflow-wrap:anywhere;-webkit-user-select:all;user-select:all}`

// pageStyleHash is the sha256 of pageStyle, base64 (a test recomputes it).
const pageStyleHash = "sha256-KXSD6mQMlLNT78WrakDZX9T0ELyRDSMDBeoItZ4WqkU="

// pageCSP is the default page's own Content-Security-Policy: nothing to load, nothing to run, and
// only its own style block.
const pageCSP = "default-src 'none'; style-src '" + pageStyleHash + "'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

var htmlEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")

var (
	// answerHostRe is a Host header worth showing: a plain host name, maybe with a port.
	answerHostRe = regexp.MustCompile(`^[A-Za-z0-9.-]+(?::\d{1,5})?$`)
	// httpSchemeRe: an http(s) address, in any case. Spelled out because Go's (?i) would also take
	// "ſ" for "s", which JavaScript's /i doesn't.
	httpSchemeRe = regexp.MustCompile(`^[Hh][Tt][Tt][Pp][Ss]?://`)
)

// hostOf is h, lower-cased, when it is a host worth showing; anything else is left out ("").
func hostOf(h string) string {
	if len(h) > 253 || !answerHostRe.MatchString(h) {
		return ""
	}
	return asciiLower(h)
}

// answerHost is the host a visitor asked for: the first X-Forwarded-Host when a proxy set a usable
// one, else the request's Host ("" when neither is usable).
func answerHost(r *http.Request) string {
	first, _, _ := strings.Cut(headerValue(r, "x-forwarded-host"), ",")
	if h := hostOf(sign.TrimJS(first)); h != "" {
		return h
	}
	return hostOf(r.Host)
}

// contactLink is Block.Contact as a link: an http(s) address reads "the site’s team", an email
// address reads as itself.
func contactLink(c string) string {
	e := htmlEscaper.Replace(c)
	if httpSchemeRe.MatchString(c) {
		return `<a href="` + e + `">the site’s team</a>`
	}
	return `<a href="mailto:` + e + `">` + e + `</a>`
}

// answerPages are the default page's title and text for each reason.
var answerPages = map[Reason]struct{ title, text string }{
	ReasonFlagged:       {"This visit was blocked", "This site doesn’t let automated tools copy it, and this visit looked like one."},
	ReasonFlaggedServer: {"This visit was blocked", "This site doesn’t let automated tools copy it, and this visit looked like one."},
	ReasonRequire:       {"Reload the page to continue", "This page needs its security check to run. Reload the page; if this keeps happening, allow scripts from this site."},
	ReasonPace:          {"Too many requests", "This visit sent too many requests too quickly. Try again in a moment."},
}

var answerMessages = map[Reason]string{
	ReasonFlagged:       "This visit was blocked. This site doesn't let automated tools copy it.",
	ReasonFlaggedServer: "This visit was blocked. This site doesn't let automated tools copy it.",
	ReasonRequire:       "This request needs the page's security check. Reload the page and try again.",
	ReasonPace:          "Too many requests. Try again in a moment.",
}

// defaultAnswer is the answer for a decision: a short page for page loads, JSON with a stable code
// otherwise (csp is the page's own Content-Security-Policy; "" for JSON). It speaks for the site
// (its host, never Reguard's name), and a blocked visitor gets a reference (the visitor id) to send
// the site's team, who look it up and can unblock it.
func defaultAnswer(reason Reason, wantsHTML bool, ctx answerContext) (contentType, body, csp string) {
	blocked := reason == ReasonFlagged || reason == ReasonFlaggedServer
	visitor := ""
	if blocked {
		visitor = visitorIDOf(ctx.visitor)
	}
	if !wantsHTML {
		body = `{"error":` + jsonQuote(answerMessages[reason]) + `,"code":` + jsonQuote(answerCodes[reason])
		if visitor != "" {
			body += `,"reference":` + jsonQuote(visitor)
		}
		return "application/json", body + `}`, ""
	}
	p := answerPages[reason]
	host := ""
	if h := hostOf(ctx.host); h != "" {
		host = `<p class="host">` + htmlEscaper.Replace(h) + `</p>`
	}
	who := ""
	if blocked {
		to := "the site’s team"
		if ctx.contact != "" {
			to = contactLink(ctx.contact)
		}
		if visitor != "" {
			who = `<p class="who">If you’re a person, sorry about that. Send this code to ` + to + ` so they can look into it.</p><p class="ref">Reference <code>` + visitor + `</code></p>`
		} else {
			who = `<p class="who">If you’re a person, sorry about that. Let ` + to + ` know so they can look into it.</p>`
		}
	}
	body = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex"><meta name="color-scheme" content="light dark"><title>` +
		p.title + `</title><style>` + pageStyle + `</style></head><body><main>` + host + `<h1>` + p.title + `</h1><p>` + p.text + `</p>` + who + `</main></body></html>`
	return "text/html; charset=utf-8", body, pageCSP
}

// jsonQuote quotes the fixed messages above and visitor ids (plain ASCII, no characters JSON
// escapes but quotes).
func jsonQuote(s string) string { return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"` }

// DefaultBlockResponse writes Reguard's default answer for a decision: the status, Cache-Control:
// no-store, a Retry-After when the status is 429 or 503, and a short page for page loads or JSON
// with a stable code ("reguard.blocked", "reguard.require", "reguard.pace") otherwise. A page comes
// with its own Content-Security-Policy and X-Robots-Tag: noindex. A blocked visitor's page names
// your site (the request's host, or a proxy's X-Forwarded-Host), shows the visitor id as a
// reference and offers Block.Contact; JSON carries the reference too. A Block.Respond can fall back
// to it: the middleware keeps Block.Contact on the request it hands over, like the verdict.
func DefaultBlockResponse(w http.ResponseWriter, r *http.Request, d *Decision) {
	if d == nil {
		return
	}
	ctx := answerContext{host: answerHost(r)}
	if s := stateOf(r.Context()); s != nil {
		ctx.contact = s.contact
	}
	if d.Verdict != nil {
		ctx.visitor = d.Verdict.Visitor
	}
	contentType, body, csp := defaultAnswer(d.Reason, wantsPage(r), ctx)
	h := w.Header()
	if sendsRetryAfter(d.Status) {
		h.Set("Retry-After", strconv.Itoa(d.RetryAfter))
	}
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", contentType)
	if csp != "" {
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Robots-Tag", "noindex")
	}
	h.Del("Content-Length")
	w.WriteHeader(d.Status)
	_, _ = w.Write([]byte(body))
}

// wantsPage: a page load gets the short HTML page; anything else (API calls, assets) gets JSON.
func wantsPage(r *http.Request) bool {
	if headerValue(r, "sec-fetch-dest") == "document" {
		return true
	}
	return strings.Contains(asciiLower(headerValue(r, "accept")), "text/html")
}

// isPreflight: a CORS preflight never carries cookies, so Require can't judge it (and never needs
// to).
func isPreflight(r *http.Request) bool {
	return r.Method == http.MethodOptions && headerValue(r, "access-control-request-method") != ""
}
