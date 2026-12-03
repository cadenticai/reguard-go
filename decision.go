package reguard

import (
	"net/http"
	"strconv"
	"strings"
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
	// RetryAfter is the Retry-After it sends, in seconds.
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

func answerPage(title, text string) string {
	return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>` +
		title + `</title></head><body><h1>` + title + `</h1><p>` + text + `</p></body></html>`
}

var (
	blockHTML   = answerPage("Please slow down", "This browser looks like it is being driven by an automated tool. Try again in a few minutes.")
	requireHTML = answerPage("Reload the page to continue", "This page needs its security check to run. Reload the page; if this keeps happening, allow scripts from this site.")
)

const paceText = "Too many requests. Slow down and try again in a moment."

var answerMessages = map[Reason]string{
	ReasonFlagged:       "Too many automated requests from this browser. Try again in a few minutes.",
	ReasonFlaggedServer: "Too many automated requests from this browser. Try again in a few minutes.",
	ReasonRequire:       "This request needs the page's security check. Reload the page and try again.",
	ReasonPace:          paceText,
}

// defaultAnswer is the answer for a decision: an HTML page for page loads (pace in plain text),
// JSON with a stable code otherwise.
func defaultAnswer(reason Reason, wantsHTML bool) (contentType, body string) {
	if wantsHTML {
		switch reason {
		case ReasonPace:
			return "text/plain; charset=utf-8", paceText
		case ReasonRequire:
			return "text/html; charset=utf-8", requireHTML
		}
		return "text/html; charset=utf-8", blockHTML
	}
	return "application/json", `{"error":` + jsonQuote(answerMessages[reason]) + `,"code":` + jsonQuote(answerCodes[reason]) + `}`
}

// jsonQuote quotes the fixed messages above (plain ASCII, no characters JSON escapes but quotes).
func jsonQuote(s string) string { return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"` }

// DefaultBlockResponse writes Reguard's default answer for a decision: the status, Retry-After,
// Cache-Control: no-store, and a short HTML page for page loads or JSON with a stable code
// ("reguard.blocked", "reguard.require", "reguard.pace"). A Block.Respond can fall back to it.
func DefaultBlockResponse(w http.ResponseWriter, r *http.Request, d *Decision) {
	if d == nil {
		return
	}
	contentType, body := defaultAnswer(d.Reason, wantsPage(r))
	h := w.Header()
	h.Set("Retry-After", strconv.Itoa(d.RetryAfter))
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", contentType)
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
