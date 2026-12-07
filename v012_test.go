package reguard

// 0.12, mirroring packages/node/test/v012.test.ts: the block page speaks for the site, says
// "blocked" (403), and gives a person a way out: the visitor id as a reference for the site's team,
// and Block.Contact.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

var testVID = "vis_" + strings.Repeat("Ab3-_", 4) + "xy"

func TestDefaultAnswers(t *testing.T) {
	t.Run("pins the page's one style block by hash in its own CSP", func(t *testing.T) {
		sum := sha256.Sum256([]byte(pageStyle))
		if want := "sha256-" + base64.StdEncoding.EncodeToString(sum[:]); pageStyleHash != want {
			t.Errorf("pageStyleHash %s, want %s", pageStyleHash, want)
		}
		if want := "default-src 'none'; style-src '" + pageStyleHash + "'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"; pageCSP != want {
			t.Errorf("pageCSP %s", pageCSP)
		}
		_, body, csp := defaultAnswer(ReasonFlagged, true, answerContext{})
		if csp != pageCSP || !strings.Contains(body, "<style>"+pageStyle+"</style>") {
			t.Errorf("csp %q, body %q", csp, body)
		}
		for _, loads := range []string{"<script", "<img", "<link", "http://", "https://"} { // nothing to load, nothing to run
			if strings.Contains(body, loads) {
				t.Errorf("the page has %q", loads)
			}
		}
	})

	t.Run("a blocked page load: the site's host, the reference, the contact", func(t *testing.T) {
		_, page, _ := defaultAnswer(ReasonFlagged, true, answerContext{host: "Shop.Example:8443", visitor: testVID, contact: "help@shop.example"})
		for _, want := range []string{
			"<title>This visit was blocked</title>",
			`<p class="host">shop.example:8443</p>`,
			`<p class="ref">Reference <code>` + testVID + `</code></p>`,
			`Send this code to <a href="mailto:help@shop.example">help@shop.example</a> so they can look into it.`,
			`<meta name="robots" content="noindex">`,
		} {
			if !strings.Contains(page, want) {
				t.Errorf("no %s in %s", want, page)
			}
		}
		_, link, _ := defaultAnswer(ReasonFlaggedServer, true, answerContext{visitor: testVID, contact: "https://shop.example/help?a=1&b=2"})
		if !strings.Contains(link, `Send this code to <a href="https://shop.example/help?a=1&amp;b=2">the site’s team</a>`) || strings.Contains(link, `class="host"`) {
			t.Errorf("link: %s", link)
		}
		// The scheme in any case is a link, as in JavaScript's /i.
		if _, upper, _ := defaultAnswer(ReasonFlagged, true, answerContext{contact: "HTTPS://Shop.Example/Help"}); !strings.Contains(upper, `<a href="HTTPS://Shop.Example/Help">the site’s team</a>`) {
			t.Errorf("upper-case scheme: %s", upper)
		}
	})

	t.Run("leaves out what it can't use: a hostile host, a malformed id", func(t *testing.T) {
		_, page, _ := defaultAnswer(ReasonFlagged, true, answerContext{host: `"><script>alert(1)</script>`, visitor: "vis_short"})
		for _, never := range []string{"<script", `class="host"`, "Reference"} {
			if strings.Contains(page, never) {
				t.Errorf("%s in %s", never, page)
			}
		}
		if !strings.Contains(page, "Let the site’s team know so they can look into it.") {
			t.Errorf("no way out: %s", page)
		}
		if got := hostOf(strings.Repeat("a", 250) + ".example"); got != "" {
			t.Errorf("a host over 253 characters: %q", got)
		}
	})

	t.Run("JSON for everything else: a stable code, and the reference when there is one", func(t *testing.T) {
		decode := func(reason Reason, ctx answerContext) map[string]any {
			t.Helper()
			ct, body, csp := defaultAnswer(reason, false, ctx)
			if ct != "application/json" || csp != "" {
				t.Errorf("%s: %s, csp %q", reason, ct, csp)
			}
			var out map[string]any
			if err := json.Unmarshal([]byte(body), &out); err != nil {
				t.Fatalf("%s: %v in %s", reason, err, body)
			}
			return out
		}
		want := map[string]any{"error": "This visit was blocked. This site doesn't let automated tools copy it.", "code": "reguard.blocked", "reference": testVID}
		if got := decode(ReasonFlagged, answerContext{visitor: testVID}); !reflect.DeepEqual(got, want) {
			t.Errorf("flagged: %v", got)
		}
		if got := decode(ReasonFlagged, answerContext{}); got["reference"] != nil {
			t.Errorf("a reference without a visitor: %v", got)
		}
		want = map[string]any{"error": "Too many requests. Try again in a moment.", "code": "reguard.pace"}
		if got := decode(ReasonPace, answerContext{visitor: testVID}); !reflect.DeepEqual(got, want) {
			t.Errorf("pace: %v", got)
		}
	})

	t.Run("require and pace pages share the design, without the person's way out", func(t *testing.T) {
		for _, reason := range []Reason{ReasonRequire, ReasonPace} {
			ct, body, csp := defaultAnswer(reason, true, answerContext{host: "shop.example", visitor: testVID, contact: "help@shop.example"})
			if ct != "text/html; charset=utf-8" || csp != pageCSP || !strings.Contains(body, `<p class="host">shop.example</p>`) || strings.Contains(body, "Reference") || strings.Contains(body, "help@shop.example") {
				t.Errorf("%s: %s %q %s", reason, ct, csp, body)
			}
		}
		if _, body, _ := defaultAnswer(ReasonPace, true, answerContext{}); !strings.Contains(body, "<h1>Too many requests</h1>") {
			t.Errorf("pace page: %s", body)
		}
	})

	t.Run("Retry-After goes only with 429 and 503", func(t *testing.T) {
		for status, want := range map[int]bool{403: false, 429: true, 503: true, 451: false} {
			if sendsRetryAfter(status) != want {
				t.Errorf("%d: %v", status, !want)
			}
		}
	})

	t.Run("the host: a proxy's first X-Forwarded-Host when it's usable, else Host", func(t *testing.T) {
		req := func(host string, forwarded ...string) *http.Request {
			r := httptest.NewRequest("GET", "/", nil)
			r.Host = host
			for _, f := range forwarded {
				r.Header.Add("X-Forwarded-Host", f)
			}
			return r
		}
		for _, c := range []struct {
			r    *http.Request
			want string
		}{
			{req("10.0.0.5:3000", "shop.example, cdn.internal"), "shop.example"},
			{req("10.0.0.5:3000", "shop.example", "cdn.internal"), "shop.example"}, // two header lines: the first
			{req("shop.example", "<bad>"), "shop.example"},
			{req("SHOP.example:443"), "shop.example:443"},
			{req(""), ""},
		} {
			if got := answerHost(c.r); got != c.want {
				t.Errorf("%q %v: got %q, want %q", c.r.Host, c.r.Header, got, c.want)
			}
		}
	})
}

func TestBlockContactAnd403(t *testing.T) {
	code := func(contact string) string {
		t.Helper()
		b, err := checkBlock(&Block{Contact: contact})
		var ce *ConfigError
		switch {
		case errors.As(err, &ce):
			return ce.Option + " " + string(ce.Code)
		case err != nil:
			return "other: " + err.Error()
		}
		return "ok " + b.contact
	}

	t.Run("takes an email address or an http(s) link, nothing else", func(t *testing.T) {
		for in, want := range map[string]string{
			"  help@shop.example ":         "ok help@shop.example",
			"https://shop.example/support": "ok https://shop.example/support",
			"":                             "ok ", // none
		} {
			if got := code(in); got != want {
				t.Errorf("%q: %s, want %s", in, got, want)
			}
		}
		for _, bad := range []string{"help", "javascript:alert(1)", "ftp://x.example", "a b@shop.example", "https://x.example/" + strings.Repeat("a", 300), "   "} {
			if got := code(bad); got != "Block.Contact invalid_value" {
				t.Errorf("%q: %s", bad, got)
			}
		}
		_, err := New(Options{Key: testKey, Block: &Block{Contact: "not-an-address"}, Logger: quiet})
		var ce *ConfigError
		if !errors.As(err, &ce) || ce.Option != "Block.Contact" || ce.Code != CodeInvalidValue {
			t.Errorf("New: %v", err)
		}
	})

	// Where Go's own regexp and strings would differ from JavaScript's (outcomes checked against the
	// Node SDK).
	t.Run("as JavaScript reads it: trim, \\s, /i and length", func(t *testing.T) {
		const bad = "Block.Contact invalid_value"
		emoji := func(n int) string { return "https://x.example/" + strings.Repeat("\U0001F600", n) } // 2 UTF-16 units each
		long := func(n int) string { return "https://x.example/" + strings.Repeat("a", n) }
		for _, c := range []struct{ why, in, want string }{
			{"the scheme in any case", "HTTPS://Shop.Example/Help", "ok HTTPS://Shop.Example/Help"},
			{"Go's (?i) would take ſ for s", "http\u017f://shop.example", bad},
			{"JavaScript's \\s has no-break spaces", "a\u00a0b@shop.example", bad},
			{"and vertical tabs", "a\vb@shop.example", bad},
			{"trim() takes them off the ends", "\u00a0help@shop.example\ufeff", "ok help@shop.example"},
			{"exactly 300", long(282), "ok " + long(282)},
			{"301", long(283), bad},
			{"300 UTF-16 units in 582 bytes", emoji(141), "ok " + emoji(141)},
			{"302 UTF-16 units in only 160 runes", emoji(142), bad},
		} {
			if got := code(c.in); got != c.want {
				t.Errorf("%s (%q): %s, want %s", c.why, c.in, got, c.want)
			}
		}
	})

	t.Run("blocks with 403 unless Block.Status says otherwise", func(t *testing.T) {
		if b, _ := checkBlock(&Block{}); b.status != 403 {
			t.Errorf("default: %d", b.status)
		}
		if b, _ := checkBlock(&Block{Status: 429}); b.status != 429 {
			t.Errorf("429: %d", b.status)
		}
	})
}

func TestBlockPageInTheMiddleware(t *testing.T) {
	cookie := func(t *testing.T) string {
		return "_s=" + sidA + "; _sv=" + signed(t, payload(map[string]any{"vid": testVID}))
	}
	read := func(t *testing.T, res *http.Response) resp {
		t.Helper()
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return resp{status: res.StatusCode, header: res.Header, body: string(body)}
	}

	t.Run("a block names the public host behind a proxy and carries no Retry-After", func(t *testing.T) {
		base, _ := app(t, newTestCollector(t), Options{Block: &Block{}}, pageOrAPI)
		r := read(t, send(t, plainClient, base, "GET", "/pricing", map[string]string{"cookie": cookie(t), "accept": "text/html", "host": "10.0.0.5:3000", "x-forwarded-host": "www.shop.example"}))
		h := r.header
		if r.status != 403 || h.Get("Retry-After") != "" || h.Get("Cache-Control") != "no-store" || h.Get("Content-Security-Policy") != pageCSP || h.Get("X-Robots-Tag") != "noindex" {
			t.Errorf("headers: %d %v", r.status, h)
		}
		if !strings.Contains(r.body, `<p class="host">www.shop.example</p>`) || !strings.Contains(r.body, `<code>`+testVID+`</code>`) || !strings.Contains(r.body, "Send this code to the site’s team") {
			t.Errorf("page: %s", r.body)
		}
		// Without a usable X-Forwarded-Host: the request's own Host.
		r = read(t, send(t, plainClient, base, "GET", "/pricing", map[string]string{"cookie": cookie(t), "accept": "text/html", "host": "Shop.Example"}))
		if !strings.Contains(r.body, `<p class="host">shop.example</p>`) {
			t.Errorf("host: %s", r.body)
		}
	})

	t.Run("a site that keeps Block.Status 429 still gets its Retry-After", func(t *testing.T) {
		base, _ := app(t, newTestCollector(t), Options{Block: &Block{Status: 429}}, pageOrAPI)
		r := get(t, base+"/api/items", map[string]string{"cookie": cookie(t), "accept": "application/json"})
		var answer map[string]any
		_ = json.Unmarshal([]byte(r.body), &answer)
		if r.status != 429 || r.header.Get("Retry-After") != "120" || r.header.Get("Content-Security-Policy") != "" || answer["code"] != "reguard.blocked" || answer["reference"] != testVID {
			t.Errorf("%d %v %s", r.status, r.header, r.body)
		}
	})

	t.Run("Block.Contact reaches the default page, also through a Respond that falls back", func(t *testing.T) {
		const mailto = `<a href="mailto:help@shop.example">help@shop.example</a>`
		base, _ := app(t, newTestCollector(t), Options{Block: &Block{Contact: " help@shop.example ", Respond: func(w http.ResponseWriter, r *http.Request, d *Decision) {
			if r.URL.Path == "/mine" {
				w.Header().Set("X-Mine", "1")
				DefaultBlockResponse(w, r, d) // a Respond of yours falling back to the default
			}
			// anything else: doesn't answer, so the middleware sends the default
		}}}, pageOrAPI)
		for _, p := range []string{"/mine", "/silent"} {
			r := get(t, base+p, map[string]string{"cookie": cookie(t), "accept": "text/html"})
			if r.status != 403 || !strings.Contains(r.body, "Send this code to "+mailto+" so they can look into it.") || (p == "/mine") != (r.header.Get("X-Mine") == "1") {
				t.Errorf("%s: %d %v %s", p, r.status, r.header, r.body)
			}
		}
		// In a dry run your handler answers: the request the middleware hands it keeps the contact too.
		base, _ = app(t, newTestCollector(t), Options{Block: &Block{DryRun: true, Contact: "help@shop.example"}}, func(w http.ResponseWriter, r *http.Request) {
			if d := DecisionFromRequest(r); d != nil {
				DefaultBlockResponse(w, r, d)
				return
			}
			pageOrAPI(w, r)
		})
		if r := get(t, base+"/pricing", map[string]string{"cookie": cookie(t), "accept": "text/html"}); r.status != 403 || !strings.Contains(r.body, mailto) {
			t.Errorf("dry run, answered by the app: %d %s", r.status, r.body)
		}
		// A request that never went through the middleware carries no contact: the page names the
		// site's team.
		rec, req := httptest.NewRecorder(), httptest.NewRequest("GET", "http://shop.example/x", nil)
		req.Header.Set("Accept", "text/html")
		DefaultBlockResponse(rec, req, &Decision{Reason: ReasonFlagged, Status: 403, RetryAfter: 120, Verdict: &Verdict{Visitor: testVID}})
		body := rec.Body.String()
		if rec.Code != 403 || rec.Header().Get("Retry-After") != "" || strings.Contains(body, "mailto:") || !strings.Contains(body, "Send this code to the site’s team") || !strings.Contains(body, `<p class="host">shop.example</p>`) {
			t.Errorf("by hand: %d %v %s", rec.Code, rec.Header(), body)
		}
	})
}
