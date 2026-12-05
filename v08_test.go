package reguard

// 0.8, mirroring packages/node/test/v08.test.ts plus what is particular to Go: startup checks,
// trusted addresses, canonical paths, decisions (dry run, allow, respond, onBlock), Require's
// preflight and fail-open, key rotation, status, logs, tags and verdict sources, timeouts, handler
// panics, the custom HTTP client and CloseNotify.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	oldSecret = "old-secret_xyz"
	oldKey    = "rgk.shop.v0." + oldSecret
)

// signedWith is a verdict cookie for sid, signed with secret, with these claims.
func signedWith(t *testing.T, secret, sid string, claims []any) string {
	t.Helper()
	p := payload(map[string]any{"sid": sid, "claims": claims, "exp": time.Now().UnixMilli() + 10*60_000})
	body, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	b := b64url(body)
	return "_s=" + sid + "; _sv=v1." + b + "." + b64url(mac(secret, "v1."+b))
}

func TestStartupChecks(t *testing.T) {
	t.Setenv("REGUARD_KEY", "") // checked before the key: a machine without one still sees mistakes
	many := make([]string, 51)
	for i := range many {
		many[i] = fmt.Sprintf("/p%d", i)
	}
	ip := func(r *http.Request) string { return "" }
	cases := []struct {
		opts   Options
		option string
		code   ConfigErrorCode
	}{
		{Options{Block: &Block{MinStage: "alerts"}}, "Block.MinStage", CodeInvalidValue},
		{Options{Block: &Block{Labels: []Label{}}}, "Block.Labels", CodeEmptyList},
		{Options{Block: &Block{Labels: []Label{"bots"}}}, "Block.Labels", CodeInvalidValue},
		{Options{Block: &Block{Status: 200}}, "Block.Status", CodeOutOfRange},
		{Options{Block: &Block{Status: 600}}, "Block.Status", CodeOutOfRange},
		{Options{Block: &Block{DryRun: true, DryRunReasons: []Reason{ReasonPace}}}, "Block.DryRun", CodeInvalidValue},
		{Options{Block: &Block{DryRunReasons: []Reason{}}}, "Block.DryRunReasons", CodeEmptyList},
		{Options{Block: &Block{DryRunReasons: []Reason{"everything"}}}, "Block.DryRunReasons", CodeInvalidValue},
		{Options{Block: &Block{Require: []string{"api/*"}}}, "Block.Require", CodeInvalidValue},
		{Options{Block: &Block{Allow: []string{"/a b"}}}, "Block.Allow", CodeInvalidValue},
		{Options{Block: &Block{Allow: many}}, "Block.Allow", CodeOutOfRange},
		{Options{Block: &Block{RequireMaxAge: 10 * time.Millisecond}}, "Block.RequireMaxAge", CodeOutOfRange},
		{Options{Block: &Block{RequireMaxAge: 11 * time.Minute}}, "Block.RequireMaxAge", CodeOutOfRange},
		{Options{Block: &Block{RequireGrace: -time.Second}}, "Block.RequireGrace", CodeOutOfRange},
		{Options{Block: &Block{RequireGraceRequests: -2}}, "Block.RequireGraceRequests", CodeOutOfRange},
		{Options{Block: &Block{RequireGracePages: 1001}}, "Block.RequireGracePages", CodeOutOfRange},
		{Options{Block: &Block{RequireRefreshRequests: 100_001}}, "Block.RequireRefreshRequests", CodeOutOfRange},
		{Options{Block: &Block{RequireRefresh: 11 * time.Minute}}, "Block.RequireRefresh", CodeOutOfRange},
		// Go's zero means the default, so the Node vectors' 0 can't be written; negatives can.
		{Options{Block: &Block{Pace: &Pace{Documents: PaceRate{PerSecond: -1}}}}, "Block.Pace.Documents.PerSecond", CodeOutOfRange},
		{Options{Block: &Block{Pace: &Pace{Documents: PaceRate{PerSecond: 0.0001}}}}, "Block.Pace.Documents.PerSecond", CodeOutOfRange},
		{Options{Block: &Block{Pace: &Pace{API: PaceRate{PerSecond: math.NaN()}}}}, "Block.Pace.API.PerSecond", CodeInvalidValue},
		{Options{Block: &Block{Pace: &Pace{API: PaceRate{PerSecond: math.Inf(1)}}}}, "Block.Pace.API.PerSecond", CodeInvalidValue},
		{Options{Block: &Block{Pace: &Pace{NotFound: PaceRate{Burst: -1}}}}, "Block.Pace.NotFound.Burst", CodeOutOfRange},
		{Options{Block: &Block{Pace: &Pace{API: PaceRate{Burst: 100_001}}}}, "Block.Pace.API.Burst", CodeOutOfRange},
		{Options{Block: &Block{Pace: &Pace{}, NoPace: true}}, "Block.NoPace", CodeInvalidValue},
		{Options{SourceMaps: "hide"}, "SourceMaps", CodeInvalidValue},
		{Options{Ignore: []string{"healthz"}}, "Ignore", CodeInvalidValue},
		{Options{Collect: Collect{Pages: "hash"}}, "Collect.Pages", CodeInvalidValue},
		{Options{Collect: Collect{Addresses: "plain"}}, "Collect.Addresses", CodeInvalidValue},
		{Options{Collect: Collect{Skip: []string{"no-slash"}}}, "Collect.Skip", CodeInvalidValue},
		{Options{ClientIP: ClientIP{Mode: "first"}}, "ClientIP", CodeInvalidValue},
		{Options{ClientIP: ClientIP{Mode: ClientIPHops}}, "ClientIP", CodeInvalidValue},
		{Options{ClientIP: ClientIP{Hops: 33}}, "ClientIP", CodeInvalidValue},
		{Options{ClientIP: ClientIP{Hops: -1}}, "ClientIP", CodeInvalidValue},
		{Options{ClientIP: ClientIP{Proxies: []string{"10.0.0.0/33"}}}, "ClientIP", CodeInvalidValue},
		{Options{ClientIP: ClientIP{Proxies: []string{}}}, "ClientIP", CodeInvalidValue},
		{Options{ClientIP: ClientIP{Header: "x-real-ip", Hops: 1}}, "ClientIP", CodeInvalidValue},
		{Options{ClientIP: ClientIP{Header: "bad header"}}, "ClientIP", CodeInvalidValue},
		{Options{ClientIP: ClientIP{Mode: ClientIPSocket, Hops: 2}}, "ClientIP", CodeInvalidValue},
		{Options{ClientIP: ClientIP{Mode: ClientIPHeader, Hops: 2}}, "ClientIP", CodeInvalidValue},
		{Options{ClientIP: ClientIP{Func: ip, Mode: ClientIPSocket}}, "ClientIP", CodeInvalidValue},
		{Options{CookieDomain: "not a domain"}, "CookieDomain", CodeInvalidValue},
		{Options{Timeout: 50 * time.Millisecond}, "Timeout", CodeOutOfRange},
		{Options{Timeout: -time.Second}, "Timeout", CodeOutOfRange},
		{Options{FlushInterval: time.Millisecond}, "FlushInterval", CodeOutOfRange},
		{Options{Collector: "ftp://collector.example"}, "Collector", CodeInvalidValue},
	}
	for _, c := range cases {
		c.opts.Logger = quiet
		rg, err := New(c.opts)
		var ce *ConfigError
		if rg != nil || !errors.As(err, &ce) || ce.Option != c.option || ce.Code != c.code {
			t.Errorf("%+v: got %v, want %s %s", c.opts, err, c.option, c.code)
			continue
		}
		if !strings.HasPrefix(err.Error(), "reguard: "+c.option+" ") {
			t.Errorf("message %q", err)
		}
	}

	// PreviousKey needs the key's site, so it is checked once there is a key.
	if _, err := New(Options{Key: testKey, PreviousKey: "rgk.other.v1.abc", Logger: quiet}); err == nil || err.(*ConfigError).Option != "PreviousKey" {
		t.Errorf("previous key for another site: %v", err)
	}
	func() {
		defer func() {
			if ce, ok := recover().(*ConfigError); !ok || ce.Option != "Block.Status" || ce.Code != CodeOutOfRange {
				t.Errorf("MustNew panicked with %v", ce)
			}
		}()
		MustNew(Options{Block: &Block{Status: 99}, Logger: quiet})
	}()

	// The edges are fine, and None is an explicit zero.
	for _, o := range []Options{
		{Block: &Block{Status: 400, RequireMaxAge: time.Second, RequireGrace: None, RequireGraceRequests: None, RequireGracePages: None, RequireRefresh: None, RequireRefreshRequests: None}},
		{Block: &Block{Status: 599, RequireMaxAge: 10 * time.Minute, Pace: &Pace{API: PaceRate{Burst: 100_000, PerSecond: 10_000}}}},
		{ClientIP: ClientIP{Hops: 32}, Timeout: 2 * time.Minute, FlushInterval: time.Hour},
		{ClientIP: ClientIP{Mode: ClientIPProxies, Proxies: []string{"35.191.0.0/16", "2600:1900::/28", "198.51.100.1"}}},
		{ClientIP: ClientIP{Mode: ClientIPHeader, Header: "CloudFront-Viewer-Address"}},
		{ClientIP: ClientIP{Func: ip}, Collector: "https://collector.example/base"},
	} {
		o.Logger = quiet
		if _, err := New(o); err != nil {
			t.Errorf("%+v: %v", o, err)
		}
	}
	cfg, err := checkOptions(Options{Block: &Block{RequireGraceRequests: None, RequireGrace: None, Pace: &Pace{Documents: PaceRate{Burst: 2}}}})
	if err != nil || cfg.block.graceRequests != 0 || cfg.block.graceMs != 0 || cfg.block.gracePages != 3 || cfg.block.pace.Documents != (PaceRate{Burst: 2, PerSecond: 1}) || cfg.block.pace.API != defaultPace.API {
		t.Errorf("None and the pace merge: %+v %v", cfg.block, err)
	}
	if cfg.timeout != 10*time.Second || cfg.flushInterval != 2*time.Second {
		t.Errorf("defaults: %v %v", cfg.timeout, cfg.flushInterval)
	}
}

func TestNoneAndPartialPace(t *testing.T) {
	col := newTestCollector(t)
	base, _ := app(t, col, Options{Block: &Block{Require: []string{"/api/*"}, RequireGraceRequests: None}}, pageOrAPI)
	if r := get(t, base, map[string]string{"accept": "text/html"}); r.status != 200 {
		t.Fatalf("page: %d", r.status)
	}
	if r := get(t, base+"/api/items", nil); r.status != 429 {
		t.Errorf("RequireGraceRequests None opened a grace: %d", r.status)
	}

	base, _ = app(t, col, Options{Block: &Block{Pace: &Pace{Documents: PaceRate{Burst: 2}}}}, pageOrAPI)
	var s []int
	for i := 0; i < 3; i++ {
		s = append(s, get(t, fmt.Sprintf("%s/docs/%d", base, i), map[string]string{"x-forwarded-for": "198.51.100.40"}).status)
	}
	if fmt.Sprint(s) != "[200 200 429]" {
		t.Errorf("a partial rate merges with the defaults: %v", s)
	}
}

func TestVisitorAddresses(t *testing.T) {
	col := newTestCollector(t)
	t.Run("rotating the left of X-Forwarded-For doesn't help", func(t *testing.T) {
		base, _ := app(t, col, Options{Block: &Block{Pace: &Pace{Documents: PaceRate{Burst: 2, PerSecond: 0.001}}}}, pageOrAPI)
		var s []int
		for i := 0; i < 4; i++ {
			s = append(s, get(t, fmt.Sprintf("%s/docs/%d", base, i), map[string]string{"x-forwarded-for": fmt.Sprintf("6.6.6.%d, 203.0.113.60", i)}).status)
		}
		if fmt.Sprint(s) != "[200 200 429 429]" {
			t.Errorf("statuses: %v", s)
		}
	})

	// The keyed hash /_s/* passes on says which address was read.
	signedFor := func(opts Options, headers map[string]string) string {
		t.Helper()
		c := newTestCollector(t)
		opts.Collect.NoRequests = true
		base, _ := app(t, c, opts, nil)
		get(t, base+"/_s/sdk.js", headers)
		seen := c.find("/_s/sdk.js")
		if len(seen) != 1 {
			t.Fatalf("/_s/sdk.js reached the collector %d times", len(seen))
		}
		return strings.SplitN(seen[0].Header.Get("X-Reguard-Visitor"), ".", 2)[0]
	}
	hash := func(a string) string { return visitorHash(testSecret, a) }
	xff := map[string]string{"x-forwarded-for": "6.6.6.6, 203.0.113.61"}
	for _, c := range []struct {
		what    string
		opts    Options
		headers map[string]string
		want    string
	}{
		{"auto: the entry your proxy appended", Options{}, xff, hash("203.0.113.61")},
		{"socket", Options{ClientIP: ClientIP{Mode: ClientIPSocket}}, xff, hash("127.0.0.1")},
		{"hops", Options{ClientIP: ClientIP{Hops: 2}}, xff, hash("6.6.6.6")},
		{"proxies", Options{ClientIP: ClientIP{Proxies: []string{"203.0.113.0/24"}}}, xff, hash("6.6.6.6")},
		{"header", Options{ClientIP: ClientIP{Header: "CloudFront-Viewer-Address"}}, map[string]string{"cloudfront-viewer-address": "198.51.100.10:46532"}, hash("198.51.100.10")},
		{"func", Options{ClientIP: ClientIP{Func: func(r *http.Request) string { return r.Header.Get("X-Test-Ip") }}}, map[string]string{"x-test-ip": "[2001:db8::7]:443"}, hash("2001:db8::7")},
		{"func with no address: the peer", Options{ClientIP: ClientIP{Func: func(r *http.Request) string { return "nope" }}}, xff, hash("127.0.0.1")},
	} {
		if got := signedFor(c.opts, c.headers); got != c.want {
			t.Errorf("%s: got %s, want %s", c.what, got, c.want)
		}
	}

	logs := &logSink{}
	panicky := Options{ClientIP: ClientIP{Func: func(*http.Request) string { panic("no") }}, Logger: logs.logger(slog.LevelInfo)}
	if got := signedFor(panicky, xff); got != hash("127.0.0.1") || !strings.Contains(logs.String(), "ClientIP.Func panicked (no): using the connecting address") {
		t.Errorf("a panicking ClientIP.Func: %s %q", got, logs.String())
	}

	t.Setenv("FLY_APP_NAME", "shop") // the host is read from the environment once, by New
	if got := signedFor(Options{}, map[string]string{"fly-client-ip": "203.0.113.70", "x-forwarded-for": "6.6.6.6"}); got != hash("203.0.113.70") {
		t.Errorf("on Fly: %s", got)
	}

	// The decision carries the resolved address.
	var got []*Decision
	var mu sync.Mutex
	base, _ := app(t, col, Options{Block: &Block{OnBlock: func(d *Decision, r *http.Request) { mu.Lock(); got = append(got, d); mu.Unlock() }}}, pageOrAPI)
	get(t, base+"/api/x", map[string]string{"cookie": flaggedCookie(t), "x-forwarded-for": "6.6.6.6, 203.0.113.62"})
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].ClientIP != "203.0.113.62" {
		t.Errorf("decisions: %+v", got)
	}
}

func TestCanonicalPaths(t *testing.T) {
	col := newTestCollector(t)
	base, rg := app(t, col, Options{Block: &Block{Require: []string{"/api/*"}}, FlushInterval: time.Hour}, pageOrAPI)
	for _, c := range []struct {
		path string
		want int
	}{{"/%61pi/items", 429}, {"/static/app.js%2Emap", 404}, {"/x/..%2Fapi/items", 429}, {"/A/%2E/api", 200}} {
		if r := get(t, base+c.path, nil); r.status != c.want {
			t.Errorf("%s: %d, want %d", c.path, r.status, c.want)
		}
	}

	// An absolute-form target is cut to its path.
	conn, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = fmt.Fprint(conn, "GET http://shop.example/api/items HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\n\r\n")
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || res.StatusCode != 429 {
		t.Errorf("absolute-form: %v %v", res, err)
	}

	// Reguard's own path is judged on the decoded path, and passed on decoded.
	if r := get(t, base+"/_s/%73dk.js?v=2", nil); r.status != 200 || len(col.find("/_s/sdk.js")) != 1 || col.find("/_s/sdk.js")[0].URL != "/_s/sdk.js?v=2" {
		t.Errorf("/_s/%%73dk.js: %d %v", r.status, col.find("/_s/sdk.js"))
	}

	// Summaries keep the raw target.
	get(t, base+"/%61pi/x?q=1", map[string]string{"cookie": freshCookie(t, sidA)})
	_ = rg.Flush(context.Background())
	found := false
	for _, e := range allEvents(t, col) {
		if e["url"] == "/%61pi/x?q=" {
			found = true
		}
	}
	if !found {
		t.Errorf("raw target not kept: %v", allEvents(t, col))
	}
}

func TestDecisions(t *testing.T) {
	t.Run("dry run: decides, reports and calls OnBlock, but the app answers; maps stay served", func(t *testing.T) {
		col := newTestCollector(t)
		var got []*Decision
		var mu sync.Mutex
		base, rg := app(t, col, Options{FlushInterval: 20 * time.Millisecond, Block: &Block{DryRun: true, OnBlock: func(d *Decision, r *http.Request) { mu.Lock(); got = append(got, d); mu.Unlock() }}},
			func(w http.ResponseWriter, r *http.Request) {
				var source VerdictSource
				if v := FromRequest(r); v != nil {
					source = v.Source
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": DecisionFromRequest(r), "source": source})
			})
		r := get(t, base+"/api/items", map[string]string{"cookie": flaggedCookie(t)})
		if r.status != 200 || !strings.Contains(r.body, `"reason":"flagged","dryRun":true,"status":429,"retryAfter":120`) || !strings.Contains(r.body, `"source":"browser"`) {
			t.Errorf("app: %d %s", r.status, r.body)
		}
		mu.Lock()
		if len(got) != 1 || got[0].Reason != ReasonFlagged || !got[0].DryRun || got[0].Status != 429 || got[0].RetryAfter != 120 || got[0].Path != "/api/items" || len(got[0].Claims) != 1 {
			t.Errorf("OnBlock: %+v", got)
		}
		mu.Unlock()
		until(func() bool { return len(col.find("/_s/v1/server")) > 0 })
		if posts := col.find("/_s/v1/server"); len(posts) == 0 || !strings.Contains(posts[0].Body, `"decision":{"reason":"flagged","dryRun":true}`) {
			t.Errorf("summary: %v", posts)
		}
		if rg.Status().Blocking != "dry run" {
			t.Errorf("blocking: %s", rg.Status().Blocking)
		}
		if r := get(t, base+"/static/x.js.map", nil); r.status != 200 {
			t.Errorf("maps are only denied while enforcing: %d", r.status)
		}
	})
	t.Run("dry run per reason: enforce flagged visitors while require only reports", func(t *testing.T) {
		col := newTestCollector(t)
		base, rg := app(t, col, Options{Block: &Block{Require: []string{"/api/*"}, DryRunReasons: []Reason{ReasonRequire}}}, func(w http.ResponseWriter, r *http.Request) {
			if d := DecisionFromRequest(r); d != nil {
				w.Header().Set("X-Decision", string(d.Reason))
			}
			pageOrAPI(w, r)
		})
		if r := get(t, base+"/api/items", nil); r.status != 200 || r.header.Get("X-Decision") != "require" {
			t.Errorf("require in a dry run: %d %v", r.status, r.header)
		}
		if r := get(t, base+"/api/items", map[string]string{"cookie": flaggedCookie(t)}); r.status != 429 {
			t.Errorf("flagged, enforced: %d", r.status)
		}
		if rg.Status().Blocking != "partial dry run" {
			t.Errorf("blocking: %s", rg.Status().Blocking)
		}
		if r := get(t, base+"/static/x.js.map", nil); r.status != 404 {
			t.Errorf("maps denied while something is enforced: %d", r.status)
		}
	})
	t.Run("one decision per request: a dry-run pace decision never stops an enforced one", func(t *testing.T) {
		col := newTestCollector(t)
		var mu sync.Mutex
		var seen []string
		onBlock := func(d *Decision, r *http.Request) {
			mu.Lock()
			seen = append(seen, fmt.Sprintf("%s:%t", d.Reason, d.DryRun))
			mu.Unlock()
		}
		handler := func(w http.ResponseWriter, r *http.Request) {
			if d := DecisionFromRequest(r); d != nil {
				w.Header().Set("X-Decision", fmt.Sprintf("%s:%t", d.Reason, d.DryRun))
			}
			pageOrAPI(w, r)
		}
		paced := &Pace{Documents: PaceRate{Burst: 1, PerSecond: 0.001}}
		public := map[string]string{"x-forwarded-for": "203.0.113.90"}

		// Pace in a dry run, flagged enforced: the flagged decision answers and is the one summarized.
		base, rg := app(t, col, Options{FlushInterval: time.Hour, Block: &Block{DryRunReasons: []Reason{ReasonPace}, Pace: paced, OnBlock: onBlock}}, handler)
		if r := get(t, base+"/docs/a", public); r.status != 200 {
			t.Fatalf("first page: %d", r.status)
		}
		if r := get(t, base+"/docs/b", with(public, "cookie", flaggedCookie(t))); r.status != 429 || r.header.Get("Retry-After") != "120" || !strings.Contains(r.body, `"code":"reguard.blocked"`) {
			t.Errorf("over pace (reported) and flagged (enforced): %d %v %s", r.status, r.header, r.body)
		}
		if r := get(t, base+"/docs/c", public); r.status != 200 || r.header.Get("X-Decision") != "pace:true" {
			t.Errorf("over pace only: %d %v", r.status, r.header)
		}
		_ = rg.Flush(context.Background())
		var decisions []string
		for _, e := range allEvents(t, col) {
			if d, ok := e["decision"].(map[string]any); ok {
				decisions = append(decisions, fmt.Sprintf("%s:%v:%v", d["reason"], d["dryRun"], e["pace"]))
			}
		}
		if fmt.Sprint(decisions) != "[flagged:false:document pace:true:document]" {
			t.Errorf("summaries: %v", decisions)
		}
		mu.Lock()
		if fmt.Sprint(seen) != "[pace:true flagged:false pace:true]" {
			t.Errorf("OnBlock: %v", seen)
		}
		seen = nil
		mu.Unlock()

		// Both in a dry run: the first decision stands; OnBlock hears it once.
		base, _ = app(t, col, Options{Block: &Block{DryRun: true, Pace: paced, OnBlock: onBlock}}, handler)
		get(t, base+"/docs/a", public)
		if r := get(t, base+"/docs/b", with(public, "cookie", flaggedCookie(t))); r.status != 200 || r.header.Get("X-Decision") != "pace:true" {
			t.Errorf("two dry runs: %d %v", r.status, r.header)
		}
		mu.Lock()
		defer mu.Unlock()
		if fmt.Sprint(seen) != "[pace:true]" {
			t.Errorf("OnBlock: %v", seen)
		}
	})
	t.Run("allow: exempt paths (both forms must match), and AllowIf", func(t *testing.T) {
		col := newTestCollector(t)
		logs := &logSink{}
		base, _ := app(t, col, Options{Logger: logs.logger(slog.LevelInfo), Block: &Block{Allow: []string{"/webhooks/*"}, AllowIf: func(r *http.Request) bool {
			if r.Header.Get("X-Internal") == "panic" {
				panic("allowIf")
			}
			return r.Header.Get("X-Internal") == "yes"
		}}}, pageOrAPI)
		cookie := flaggedCookie(t)
		for _, c := range []struct {
			path, internal string
			want           int
		}{{"/webhooks/stripe", "", 200}, {"/webhooks/..%2Fapi/x", "", 429}, {"/api/x", "yes", 200}, {"/api/x", "", 429}, {"/api/x", "panic", 429}} {
			if r := get(t, base+c.path, map[string]string{"cookie": cookie, "x-internal": c.internal}); r.status != c.want {
				t.Errorf("%s %q: %d, want %d", c.path, c.internal, r.status, c.want)
			}
		}
		if !strings.Contains(logs.String(), "Block.AllowIf panicked (allowIf): treated as false") {
			t.Errorf("log: %q", logs.String())
		}
	})
	t.Run("respond: your own answer; the default when it panics or doesn't answer", func(t *testing.T) {
		col := newTestCollector(t)
		logs := &logSink{}
		base, _ := app(t, col, Options{Logger: logs.logger(slog.LevelInfo), Block: &Block{Respond: func(w http.ResponseWriter, r *http.Request, d *Decision) {
			switch {
			case strings.Contains(r.URL.Path, "panic"):
				panic("boom")
			case strings.Contains(r.URL.Path, "silent"):
				return
			}
			if FromRequest(r) == nil {
				t.Error("Respond's request carries no verdict")
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(403)
			_ = json.NewEncoder(w).Encode(map[string]any{"blocked": d.Reason})
		}}}, pageOrAPI)
		cookie := flaggedCookie(t)
		if r := get(t, base+"/api/a", map[string]string{"cookie": cookie}); r.status != 403 || strings.TrimSpace(r.body) != `{"blocked":"flagged"}` {
			t.Errorf("mine: %d %s", r.status, r.body)
		}
		for _, p := range []string{"/api/panic", "/api/silent"} {
			if r := get(t, base+p, map[string]string{"cookie": cookie}); r.status != 429 || !strings.Contains(r.body, `"code":"reguard.blocked"`) {
				t.Errorf("%s: %d %s", p, r.status, r.body)
			}
		}
		out := logs.String()
		if strings.Count(out, "Block.Respond panicked (boom): sent the default answer instead") != 1 || strings.Count(out, "Block.Respond didn't answer the request") != 1 {
			t.Errorf("log: %q", out)
		}
	})
	t.Run("the default answers carry stable codes and Retry-After", func(t *testing.T) {
		col := newTestCollector(t)
		base, _ := app(t, col, Options{Block: &Block{Require: []string{"/api/*"}}}, pageOrAPI)
		r := get(t, base+"/api/items", nil)
		if r.status != 429 || r.header.Get("Retry-After") != "5" || r.header.Get("Cache-Control") != "no-store" || r.body != `{"error":"This request needs the page's security check. Reload the page and try again.","code":"reguard.require"}` {
			t.Errorf("api: %d %v %s", r.status, r.header, r.body)
		}
		r = get(t, base+"/api/items", map[string]string{"accept": "text/html"})
		if !strings.Contains(r.body, "Reload the page to continue") || r.header.Get("Content-Type") != "text/html; charset=utf-8" || strings.Contains(r.body, "/_s/sdk.js") {
			t.Errorf("page load: %v %s", r.header, r.body)
		}
		rec := httptest.NewRecorder()
		DefaultBlockResponse(rec, httptest.NewRequest("GET", "/", nil), &Decision{Reason: ReasonPace, Status: 429, RetryAfter: 2})
		if rec.Code != 429 || rec.Header().Get("Retry-After") != "2" || rec.Body.String() != `{"error":"Too many requests. Slow down and try again in a moment.","code":"reguard.pace"}` {
			t.Errorf("DefaultBlockResponse: %d %v %s", rec.Code, rec.Header(), rec.Body)
		}
	})
}

// slowCollector answers /_s/v1/server with status (after delay); /_s/* calls hang up when hangUp is
// set, else answer 200.
type slowCollector struct {
	*httptest.Server
	mu      sync.Mutex
	status  int
	delay   time.Duration
	hangUp  bool
	batches int
}

func newSlowCollector(t *testing.T, status int) *slowCollector {
	c := &slowCollector{status: status}
	c.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		c.mu.Lock()
		status, delay, hangUp := c.status, c.delay, c.hangUp
		if r.URL.Path == "/_s/v1/server" {
			c.batches++
		}
		c.mu.Unlock()
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}
		if r.URL.Path != "/_s/v1/server" {
			if hangUp {
				conn, _, err := http.NewResponseController(w).Hijack()
				if err == nil {
					conn.Close()
				}
				return
			}
			_, _ = w.Write([]byte("/* sdk */"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(c.Close)
	return c
}

func (c *slowCollector) set(f func(c *slowCollector)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f(c)
}

func (c *slowCollector) sent() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.batches
}

func TestRequirePreflightAndFailOpen(t *testing.T) {
	t.Run("never judges a CORS preflight", func(t *testing.T) {
		col := newTestCollector(t)
		base, _ := app(t, col, Options{Block: &Block{Require: []string{"/api/*"}}}, pageOrAPI)
		if r := do(t, "OPTIONS", base+"/api/items", map[string]string{"access-control-request-method": "POST", "origin": "https://app.example"}, ""); r.status != 200 {
			t.Errorf("preflight: %d", r.status)
		}
		if r := do(t, "OPTIONS", base+"/api/items", nil, ""); r.status != 429 {
			t.Errorf("a plain OPTIONS is judged: %d", r.status)
		}
	})
	t.Run("stays open while Reguard can't take summaries, and closes again when it can", func(t *testing.T) {
		col := newSlowCollector(t, 503)
		logs := &logSink{}
		base, rg := app(t, nil, Options{Collector: col.URL, FlushInterval: 20 * time.Millisecond, Logger: logs.logger(slog.LevelInfo), Block: &Block{Require: []string{"/api/*"}}}, pageOrAPI)
		session := map[string]string{"cookie": "_s=" + sidA}
		if r := get(t, base+"/api/items", session); r.status != 429 {
			t.Fatalf("health ok: %d", r.status)
		}
		until(func() bool { return rg.Status().Collector == HealthFailing })
		if s := rg.Status(); s.Collector != HealthFailing || !s.FailOpen || s.LastError != "HTTP 503" {
			t.Fatalf("status: %+v", s)
		}
		if r := get(t, base+"/api/items", session); r.status != 200 {
			t.Errorf("fail-open: %d", r.status)
		}
		col.set(func(c *slowCollector) { c.status = 200 })
		until(func() bool { return rg.Status().Collector == HealthOK })
		if r := get(t, base+"/api/items", session); r.status != 429 {
			t.Errorf("recovered: %d", r.status)
		}
		out := logs.String()
		if !strings.Contains(out, "WARN reguard: can't reach Reguard (HTTP 503): summaries are dropped and require routes stay open until it answers") || !strings.Contains(out, "INFO reguard: reaching Reguard again") {
			t.Errorf("log: %q", out)
		}
	})
	t.Run("a rejected key and a paused plan open it too; another 4xx changes nothing", func(t *testing.T) {
		for _, c := range []struct {
			status int
			state  HealthState
			level  string
			text   string
		}{
			{401, HealthRejected, "ERROR", "Reguard rejected REGUARD_KEY (HTTP 401)"},
			{403, HealthRejected, "ERROR", "Reguard rejected REGUARD_KEY (HTTP 403)"},
			{429, HealthPaused, "WARN", "your plan's monthly requests are used up"},
			{400, HealthOK, "ERROR", "Reguard refused a batch of summaries (HTTP 400)"},
		} {
			col := newSlowCollector(t, c.status)
			logs := &logSink{}
			base, rg := app(t, nil, Options{Collector: col.URL, FlushInterval: 20 * time.Millisecond, Logger: logs.logger(slog.LevelInfo), Block: &Block{Require: []string{"/api/*"}}}, pageOrAPI)
			session := map[string]string{"cookie": "_s=" + sidA}
			get(t, base+"/api/items", session)
			until(func() bool { return strings.Contains(logs.String(), c.text) })
			for i := 0; i < 3; i++ {
				get(t, base+"/docs/x", session)
			}
			time.Sleep(80 * time.Millisecond)
			s := rg.Status()
			if s.Collector != c.state || s.FailOpen != (c.state != HealthOK) || strings.Count(logs.String(), c.text) != 1 || !strings.Contains(logs.String(), c.level+" reguard: "+c.text) {
				t.Errorf("%d: %+v %q", c.status, s, logs.String())
			}
			if want := map[bool]int{true: 200, false: 429}[c.state != HealthOK]; get(t, base+"/api/items", session).status != want {
				t.Errorf("%d: require should answer %d", c.status, want)
			}
			if c.state != HealthOK && col.sent() != 1 {
				t.Errorf("%d: %d batches sent while refused", c.status, col.sent())
			}
		}
	})
	t.Run("nothing a visitor sends moves it", func(t *testing.T) {
		col := newSlowCollector(t, 200)
		col.set(func(c *slowCollector) { c.hangUp = true })
		base, rg := app(t, nil, Options{Collector: col.URL, FlushInterval: 20 * time.Millisecond, Block: &Block{Require: []string{"/api/*"}}}, pageOrAPI)
		for i := 0; i < 3; i++ {
			if r := get(t, base+"/_s/sdk.js", nil); r.status != 502 {
				t.Errorf("/_s/* while Reguard hangs up: %d", r.status)
			}
		}
		if s := rg.Status(); s.Collector != HealthOK || s.FailOpen {
			t.Errorf("status: %+v", s)
		}
		if r := get(t, base+"/api/items", nil); r.status != 429 {
			t.Errorf("require: %d", r.status)
		}
	})
}

func TestKeysStatusAndLogs(t *testing.T) {
	t.Run("verdicts signed with the previous key verify during a rotation", func(t *testing.T) {
		col := newTestCollector(t)
		h := func(w http.ResponseWriter, r *http.Request) {
			if v := FromRequest(r); v != nil {
				_, _ = fmt.Fprint(w, v.Source)
			}
		}
		base, _ := app(t, col, Options{PreviousKey: oldKey}, h)
		if r := get(t, base, map[string]string{"cookie": signedWith(t, oldSecret, sidA, []any{})}); r.body != "browser" {
			t.Errorf("previous key: %q", r.body)
		}
		t.Setenv("REGUARD_KEY_PREVIOUS", oldKey)
		base, _ = app(t, col, Options{}, h)
		if r := get(t, base, map[string]string{"cookie": signedWith(t, oldSecret, sidA, []any{})}); r.body != "browser" {
			t.Errorf("REGUARD_KEY_PREVIOUS: %q", r.body)
		}
		t.Setenv("REGUARD_KEY_PREVIOUS", "rgk.other.v1."+oldSecret)
		logs := &logSink{}
		base, _ = app(t, col, Options{Logger: logs.logger(slog.LevelInfo)}, h)
		if r := get(t, base, map[string]string{"cookie": signedWith(t, oldSecret, sidA, []any{})}); r.body != "" || !strings.Contains(logs.String(), "REGUARD_KEY_PREVIOUS isn't an earlier key for site shop: ignored.") {
			t.Errorf("a previous key for another site: %q %q", r.body, logs.String())
		}
	})
	t.Run("status for health endpoints", func(t *testing.T) {
		col := newTestCollector(t)
		_, rg := app(t, col, Options{Block: &Block{}, FlushInterval: time.Hour}, pageOrAPI)
		s := rg.Status()
		if !s.Enabled || s.Site != "shop" || s.KeyFingerprint != keyFingerprint(testSecret) || !regexp.MustCompile(`^[\w-]{8}$`).MatchString(s.KeyFingerprint) ||
			s.Collector != HealthOK || s.FailOpen || s.Blocking != "on" || s.Queued != 0 || s.Since.IsZero() {
			t.Errorf("status: %+v", s)
		}
		b, _ := json.Marshal(s)
		for _, k := range []string{`"enabled":true`, `"keyFingerprint":`, `"collector":"ok"`, `"failOpen":false`, `"queued":0`, `"blocking":"on"`} {
			if !strings.Contains(string(b), k) {
				t.Errorf("status JSON %s lacks %s", b, k)
			}
		}
		if s := mustNew(t, Options{Key: testKey, Collect: Collect{NoRequests: true}}).Status(); s.Collector != HealthOff {
			t.Errorf("summaries off: %+v", s)
		}
		t.Setenv("REGUARD_KEY", "")
		if s := mustNew(t, Options{}).Status(); s.Enabled || s.Collector != HealthOff || s.Blocking != "off" || s.FailOpen {
			t.Errorf("no key: %+v", s)
		}
	})
	t.Run("a missing key, a malformed one and an old one each say so", func(t *testing.T) {
		t.Setenv("REGUARD_KEY", "")
		t.Setenv("REGUARD_ENV", "")
		t.Setenv("ENV", "")
		for _, c := range []struct {
			key, want, level string
			env              string
		}{
			{"", "REGUARD_KEY is not set: passing every request through", "WARN", ""},
			{`"rgk.shop.v1.abc"`, `REGUARD_KEY isn't a Reguard key (expected rgk.<site>.v<n>.<secret>; got "\"rgk…", 17 characters (it has quotes around it: remove them)). Passing every request through.`, "WARN", ""},
			{"bare_secret", "this key has no site id (a key from before v0.4)", "WARN", ""},
			{"", "REGUARD_KEY is not set", "ERROR", "production"},
		} {
			t.Setenv("REGUARD_ENV", c.env)
			logs := &logSink{}
			rg := mustNew(t, Options{Key: c.key, Logger: logs.logger(slog.LevelInfo)})
			out := logs.String()
			if rg.Site() != "" || !strings.Contains(out, c.level+" reguard: "+c.want) {
				t.Errorf("%q: %q", c.key, out)
			}
			if strings.Contains(out, "abc") {
				t.Errorf("the key's secret was logged: %q", out)
			}
		}
	})
	t.Run("debug: the setup at startup and each decision", func(t *testing.T) {
		col := newTestCollector(t)
		for _, level := range []slog.Level{slog.LevelDebug, slog.LevelInfo} {
			logs := &logSink{}
			base, _ := app(t, col, Options{Debug: true, Logger: logs.logger(level), Block: &Block{Require: []string{"/api/*"}, DryRunReasons: []Reason{ReasonRequire}}}, pageOrAPI)
			get(t, base+"/api/x", map[string]string{"cookie": flaggedCookie(t)})
			get(t, base+"/api/y", map[string]string{"x-forwarded-for": "203.0.113.5"})
			out := logs.String()
			wantLevel := map[slog.Level]string{slog.LevelDebug: "DEBUG", slog.LevelInfo: "INFO"}[level]
			for _, want := range []string{
				wantLevel + " reguard: on for site shop (key v1, fingerprint " + keyFingerprint(testSecret) + "); collector " + col.URL + `; blocking partial dry run (dry run: require); client address "auto"; source maps denied`,
				wantLevel + " reguard: blocked GET /api/x: flagged from 127.0.0.1",
				wantLevel + " reguard: would block GET /api/y: require from 203.0.113.5",
			} {
				if !strings.Contains(out, want) {
					t.Errorf("log lacks %s:\n%s", want, out)
				}
			}
		}
		t.Setenv("REGUARD_DEBUG", "1")
		logs := &logSink{}
		app(t, col, Options{Logger: logs.logger(slog.LevelInfo)}, pageOrAPI)
		if !strings.Contains(logs.String(), "reguard: on for site shop") {
			t.Errorf("REGUARD_DEBUG=1: %q", logs.String())
		}
	})
	t.Run("a crowd of sessions behind one address is warned about once", func(t *testing.T) {
		col := newTestCollector(t)
		logs := &logSink{}
		base, _ := app(t, col, Options{Logger: logs.logger(slog.LevelInfo), Collect: Collect{NoRequests: true}}, pageOrAPI)
		for i := 0; i < 210; i++ {
			get(t, base+"/docs", map[string]string{"cookie": fmt.Sprintf("_s=crowd%04d", i), "x-forwarded-for": "6.6.6.6, 203.0.113.80"})
			get(t, base+"/docs", map[string]string{"cookie": fmt.Sprintf("_s=inside%04d", i)}) // internal: never counted
		}
		out := logs.String()
		if strings.Count(out, "200 different browser sessions came from one address") != 1 || !strings.Contains(out, "(203.0.113.80, read from forwarded)") || strings.Contains(out, "127.0.0.1") {
			t.Errorf("log: %q", out)
		}
	})
	t.Run("verdicts that look current but fail their signature mean a wrong key", func(t *testing.T) {
		col := newTestCollector(t)
		logs := &logSink{}
		base, _ := app(t, col, Options{Logger: logs.logger(slog.LevelInfo), Collect: Collect{NoRequests: true}}, pageOrAPI)
		for i := 0; i < 19; i++ {
			get(t, base, map[string]string{"cookie": signedWith(t, "another-secret", fmt.Sprintf("sid%02d", i), []any{})})
		}
		if strings.Contains(logs.String(), "signature") {
			t.Errorf("warned after 19: %q", logs.String())
		}
		for i := 0; i < 5; i++ {
			get(t, base, map[string]string{"cookie": signedWith(t, "another-secret", fmt.Sprintf("sidB%02d", i), []any{})})
		}
		if n := strings.Count(logs.String(), "ERROR reguard: most visitors' verdicts carry a signature this key doesn't match"); n != 1 {
			t.Errorf("warned %d times: %q", n, logs.String())
		}
	})
	t.Run("a dry run's decisions are counted and logged once a minute, never per request", func(t *testing.T) {
		defer func(d time.Duration) { dryRunEvery = d }(dryRunEvery)
		dryRunEvery = 200 * time.Millisecond // a minute, for a test
		col := newTestCollector(t)
		logs := &logSink{}
		base, _ := app(t, col, Options{Logger: logs.logger(slog.LevelInfo), Block: &Block{DryRun: true, Require: []string{"/api/*"}}}, pageOrAPI)
		for i := 0; i < 10; i++ {
			get(t, base+"/docs", map[string]string{"cookie": flaggedCookie(t)})
		}
		get(t, base+"/api/x", nil)
		get(t, base+"/api/y", nil)
		until(func() bool { return strings.Contains(logs.String(), "dry run:") })
		time.Sleep(300 * time.Millisecond)
		line := regexp.MustCompile(`INFO reguard: dry run: would have answered (\d+) requests? in the last minute \(([a-z_]+ \d+(?:, [a-z_]+ \d+)*)\)`)
		total, lines := 0, 0
		for _, m := range line.FindAllStringSubmatch(logs.String(), -1) {
			lines++
			var n int
			_, _ = fmt.Sscan(m[1], &n)
			total += n
		}
		if total != 12 || lines == 0 || lines > 2 || strings.Count(logs.String(), "dry run:") != lines {
			t.Errorf("%d lines for %d decisions: %q", lines, total, logs.String())
		}
		if lines == 1 && !strings.Contains(logs.String(), "(flagged 10, require 2)") {
			t.Errorf("log: %q", logs.String())
		}
	})
	t.Run("a logger with a discard handler silences it; nil is slog.Default()", func(t *testing.T) {
		logs := &logSink{}
		defer func(l *slog.Logger, w io.Writer, flags int) {
			slog.SetDefault(l)
			log.SetOutput(w) // SetDefault pointed the log package at the handler
			log.SetFlags(flags)
		}(slog.Default(), log.Writer(), log.Flags())
		slog.SetDefault(logs.logger(slog.LevelInfo))
		discard := slog.New(slog.NewTextHandler(io.Discard, nil))
		mustNew(t, Options{Key: testKey, Debug: true, Collect: Collect{NoRequests: true}, Logger: discard})
		if logs.String() != "" {
			t.Errorf("silenced: %q", logs.String())
		}
		rg, err := New(Options{Key: testKey, Debug: true, Collect: Collect{NoRequests: true}}) // Logger nil
		if err != nil || rg.Site() != "shop" || !strings.Contains(logs.String(), "INFO reguard: on for site shop") {
			t.Errorf("slog.Default: %v %q", err, logs.String())
		}
	})
}

func TestTagsAndVerdictSources(t *testing.T) {
	t.Run("ScriptTag, a CSP nonce picked up from the page's policy, and CookieDomain", func(t *testing.T) {
		col := newTestCollector(t)
		base, rg := app(t, col, Options{CookieDomain: ".Example.com"}, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'nonce-r4nd0m'")
			_, _ = w.Write([]byte("<html><head></head><body></body></html>"))
		})
		want := `<script async src="/_s/sdk.js" data-site="shop" data-cookie-domain="example.com" nonce="r4nd0m"></script>`
		if r := get(t, base, map[string]string{"accept": "text/html"}); !strings.Contains(r.body, want) {
			t.Errorf("injected: %s", r.body)
		}
		if got := rg.ScriptTag("abc"); got != template.HTML(`<script async src="/_s/sdk.js" data-site="shop" data-cookie-domain="example.com" nonce="abc"></script>`) {
			t.Errorf("ScriptTag: %s", got)
		}
		if got := rg.ScriptTag("bad nonce"); strings.Contains(string(got), "nonce") {
			t.Errorf("a nonce that doesn't look like one: %s", got)
		}
		var page strings.Builder
		tpl := template.Must(template.New("p").Parse(`<head>{{.}}</head>`))
		_ = tpl.Execute(&page, rg.ScriptTag(""))
		if page.String() != `<head><script async src="/_s/sdk.js" data-site="shop" data-cookie-domain="example.com"></script></head>` {
			t.Errorf("in html/template: %s", page.String())
		}
		t.Setenv("REGUARD_KEY", "")
		if got := mustNew(t, Options{}).ScriptTag("abc"); got != "" {
			t.Errorf("no key: %q", got)
		}
	})
	t.Run("sources: browser, server and both", func(t *testing.T) {
		col := newTestCollector(t)
		sid := strings.Repeat("e", 24)
		pushedClaim := map[string]string{"rule": "exploration.claim.crawler_plus_enumeration", "label": "automated_exploration", "stage": "alert"}
		col.answer(200, map[string]any{"flagged": map[string]any{"sessions": []any{map[string]any{"sid": sid, "claims": []any{pushedClaim}}}}})
		var mu sync.Mutex
		var seen []*Verdict
		base, rg := app(t, col, Options{FlushInterval: time.Hour}, func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			seen = append(seen, FromRequest(r))
			mu.Unlock()
		})
		get(t, base, map[string]string{"cookie": "_s=" + sid})
		_ = rg.Flush(context.Background()) // the reply flags the session
		get(t, base, map[string]string{"cookie": "_s=" + sid})
		get(t, base, map[string]string{"cookie": signedWith(t, testSecret, sid, []any{})})
		get(t, base, map[string]string{"cookie": signedWith(t, testSecret, sid, []any{pushedClaim})})
		get(t, base, map[string]string{"cookie": signedWith(t, testSecret, sidA, []any{})})
		mu.Lock()
		defer mu.Unlock()
		if len(seen) != 5 || seen[0] != nil {
			t.Fatalf("verdicts: %v", seen)
		}
		if v := seen[1]; v == nil || v.Source != SourceServer || v.Outcome != "review" || len(v.Claims) != 1 || !v.Flagged([]Label{LabelAutomatedExploration}, StageAlert) {
			t.Errorf("server: %+v", v)
		}
		if v := seen[2]; v == nil || v.Source != SourceBoth || v.Outcome != "review" || len(v.Claims) != 1 {
			t.Errorf("both, from a clean browser verdict: %+v", v)
		}
		if v := seen[3]; v == nil || v.Source != SourceBoth || len(v.Claims) != 1 {
			t.Errorf("both, deduplicated: %+v", v)
		}
		if v := seen[4]; v == nil || v.Source != SourceBrowser || v.IsFlagged() {
			t.Errorf("browser: %+v", v)
		}
	})
	t.Run("the verdict is on every request's context, nil included", func(t *testing.T) {
		col := newTestCollector(t)
		var mu sync.Mutex
		set := 0
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, ok := r.Context().Value(contextKey{}).(*requestState); ok {
				mu.Lock()
				set++
				mu.Unlock()
			}
		})
		base, _ := app(t, col, Options{Ignore: []string{"/healthz"}, Collect: Collect{Skip: []string{"/account/*"}}}, h)
		for _, p := range []string{"/", "/healthz", "/account/x", "/api/x"} {
			get(t, base+p, nil)
		}
		t.Setenv("REGUARD_KEY", "")
		srv := httptest.NewServer(mustNew(t, Options{}).Handler(h))
		defer srv.Close()
		get(t, srv.URL, nil)
		var nilRg *Reguard
		rec := httptest.NewRecorder()
		nilRg.Handler(h).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
		mu.Lock()
		defer mu.Unlock()
		if set != 6 {
			t.Errorf("set on %d of 6 requests", set)
		}
	})
}

func TestTimeouts(t *testing.T) {
	t.Run("/_s/* gives up after Timeout, and says so once", func(t *testing.T) {
		col := newSlowCollector(t, 200)
		col.set(func(c *slowCollector) { c.delay = 2 * time.Second })
		logs := &logSink{}
		var errs []error
		var mu sync.Mutex
		base, _ := app(t, nil, Options{Collector: col.URL, Timeout: 150 * time.Millisecond, Collect: Collect{NoRequests: true}, Logger: logs.logger(slog.LevelInfo),
			OnError: func(e error) { mu.Lock(); errs = append(errs, e); mu.Unlock() }}, nil)
		for i := 0; i < 2; i++ {
			start := time.Now()
			if r := get(t, base+"/_s/sdk.js", nil); r.status != 502 || time.Since(start) > time.Second {
				t.Errorf("slow collector: %d after %v", r.status, time.Since(start))
			}
		}
		col.set(func(c *slowCollector) { c.delay = 0 })
		if r := get(t, base+"/_s/sdk.js", nil); r.status != 200 {
			t.Errorf("answering again: %d", r.status)
		}
		out := logs.String()
		if strings.Count(out, "couldn't pass /_s/* to Reguard (no answer within 150ms") != 1 || !strings.Contains(out, "passing /_s/* to Reguard again") {
			t.Errorf("log: %q", out)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(errs) != 2 {
			t.Errorf("errors: %v", errs)
		}
	})
	t.Run("summaries give up after Timeout: Reguard is failing", func(t *testing.T) {
		col := newSlowCollector(t, 200)
		col.set(func(c *slowCollector) { c.delay = 2 * time.Second })
		base, rg := app(t, nil, Options{Collector: col.URL, Timeout: 150 * time.Millisecond, FlushInterval: 20 * time.Millisecond}, pageOrAPI)
		get(t, base+"/docs", map[string]string{"cookie": "_s=" + sidA})
		until(func() bool { return rg.Status().Collector == HealthFailing })
		if s := rg.Status(); s.Collector != HealthFailing || s.LastError != "no answer within 150ms" {
			t.Errorf("status: %+v", s)
		}
	})
}

func TestHandlerPanics(t *testing.T) {
	col := newTestCollector(t)
	rg := mustNew(t, Options{Key: testKey, Collector: col.URL, FlushInterval: time.Hour})
	defer rg.Close(context.Background())
	var served int
	var mu sync.Mutex
	srv := httptest.NewUnstartedServer(rg.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		served++
		mu.Unlock()
		switch r.URL.Path {
		case "/before":
			panic("before writing")
		case "/held":
			_, _ = w.Write([]byte("<!doctype html><html><head>")) // held: the page may still get its tag
			panic("while a page is held")
		case "/after":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"partial":`))
			w.(http.Flusher).Flush()
			panic("after writing")
		case "/abort":
			panic(http.ErrAbortHandler)
		}
	})))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // net/http logs the panics it recovers
	srv.Start()
	defer srv.Close()
	// A new connection each time: Go's client retries a GET whose reused connection closes.
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	session := map[string]string{"cookie": "_s=" + sidA}
	for _, p := range []string{"/before", "/held", "/abort"} {
		req, _ := http.NewRequest("GET", srv.URL+p, nil)
		req.Header.Set("Cookie", session["cookie"])
		if res, err := client.Do(req); err == nil {
			t.Errorf("%s: answered %d after a panic (nothing should be written)", p, res.StatusCode)
			res.Body.Close()
		}
	}
	req, _ := http.NewRequest("GET", srv.URL+"/after", nil)
	req.Header.Set("Cookie", session["cookie"])
	if res, err := client.Do(req); err == nil {
		_, readErr := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != 200 || readErr == nil {
			t.Errorf("/after: %d, body read error %v (the response should be cut off)", res.StatusCode, readErr)
		}
	}
	_ = rg.Flush(context.Background())
	statuses := map[string]float64{}
	for _, e := range allEvents(t, col) {
		statuses[e["url"].(string)] = e["status"].(float64)
	}
	if len(statuses) != 4 || statuses["/before"] != 500 || statuses["/held"] != 500 || statuses["/after"] != 500 || statuses["/abort"] != 500 {
		t.Errorf("summaries: %v", statuses)
	}
	mu.Lock()
	defer mu.Unlock()
	if served != 4 {
		t.Errorf("served %d", served)
	}
}

func TestCustomHTTPClient(t *testing.T) {
	col := newTestCollector(t)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	custom := &http.Client{Jar: jar, Timeout: 7 * time.Second}
	base, rg := app(t, col, Options{HTTPClient: custom, Collect: Collect{NoRequests: true}}, nil)
	if rg.client == custom || rg.client.Jar != nil || rg.client.Timeout != 7*time.Second || rg.client.CheckRedirect == nil {
		t.Errorf("copy: %+v", rg.client)
	}
	if custom.Jar != jar || custom.CheckRedirect != nil {
		t.Error("your client was changed")
	}
	// The collector sets cookies on /_s/*; without a jar they never come back on the next call.
	do(t, "POST", base+"/_s/v1/beacon", nil, "{}")
	do(t, "POST", base+"/_s/v1/beacon", nil, "{}")
	for _, s := range col.find("/_s/v1/beacon") {
		if s.Header.Get("Cookie") != "" {
			t.Errorf("a cookie reached Reguard: %q", s.Header.Get("Cookie"))
		}
	}
}

// plainWriter is a ResponseWriter that can't CloseNotify.
type plainWriter struct{ http.ResponseWriter }

func TestCloseNotify(t *testing.T) {
	// gin's c.Stream (and other streaming helpers) wait on CloseNotify to notice a client leaving.
	// gin can't be a test dependency without becoming one of this module's, so the handler below
	// does what c.Stream does with net/http.
	t.Run("a client leaving is noticed through the real writer", func(t *testing.T) {
		col := newTestCollector(t)
		noticed := make(chan struct{})
		stream := func(w http.ResponseWriter, r *http.Request) {
			cn, ok := w.(http.CloseNotifier)
			if !ok {
				t.Error("not a CloseNotifier")
				return
			}
			gone := cn.CloseNotify()
			w.Header().Set("Content-Type", "text/event-stream")
			for {
				select {
				case <-gone:
					close(noticed)
					return
				case <-time.After(10 * time.Millisecond):
					_, _ = w.Write([]byte("data: tick\n\n"))
					w.(http.Flusher).Flush()
				}
			}
		}
		base, _ := app(t, col, Options{Collect: Collect{NoRequests: true}}, stream)
		res, err := plainClient.Get(base + "/events")
		if err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(res.Body).ReadString('\n')
		if err != nil || line != "data: tick\n" {
			t.Fatalf("first event: %q %v", line, err)
		}
		res.Body.Close() // the client leaves mid-stream
		select {
		case <-noticed:
		case <-time.After(3 * time.Second):
			t.Fatal("the handler never noticed the client leaving")
		}
	})
	t.Run("through the request's context when the writer has no CloseNotify", func(t *testing.T) {
		rg := mustNew(t, Options{Key: testKey, Collector: "http://127.0.0.1:9", Collect: Collect{NoRequests: true}})
		ctx, cancel := context.WithCancel(context.Background())
		noticed := make(chan bool, 1)
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gone := w.(http.CloseNotifier).CloseNotify()
			cancel()
			select {
			case v := <-gone:
				noticed <- v
			case <-time.After(3 * time.Second):
			}
		})
		rg.Handler(h).ServeHTTP(plainWriter{httptest.NewRecorder()}, httptest.NewRequest("GET", "/stream", nil).WithContext(ctx))
		select {
		case v := <-noticed:
			if !v {
				t.Error("CloseNotify sent false")
			}
		default:
			t.Error("CloseNotify never fired")
		}
	})
}
