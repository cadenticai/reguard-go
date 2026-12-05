package reguard

// 0.10.1, mirroring packages/node/test/v0101.test.ts where it applies: claims about an address
// never touch a person's browser, case- and backslash-safe protections, an IPv6 address counted by
// its /64, a tool's request summarized at once, and a key-less passthrough that keeps verdicts.
// Then what is particular to Go: the verdict's JSON, Status without a key, the script compressed
// through the proxy, and the fresh floor.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestClaimsAboutAnAddress(t *testing.T) {
	t.Run("block the tools on it, never a person's browser on it (even its first page, before its own verdict)", func(t *testing.T) {
		col := newTestCollector(t)
		claim := map[string]string{"rule": "exploration.claim.crawler_plus_enumeration", "label": "automated_exploration", "stage": "alert"}
		col.answer(200, map[string]any{"flagged": map[string]any{"visitors": []any{
			map[string]any{"visitor": visitorHash(testSecret, "203.0.113.9"), "claims": []any{claim}},
			map[string]any{"visitor": visitorHash(testSecret, "2001:db8:1:2::1"), "claims": []any{claim}},
		}}})
		base, rg := app(t, col, Options{Block: &Block{}, FlushInterval: time.Hour}, pageOrAPI)
		from := func(address string, headers map[string]string) int {
			t.Helper()
			return get(t, base+"/pricing", with(headers, "x-forwarded-for", address)).status
		}
		curl := map[string]string{"user-agent": "curl/8.7.1"}
		// A scanner on the address: reported at once (a tool's request; the tick is an hour away), and
		// the reply flags its address.
		if s := from("203.0.113.9", curl); s != 200 {
			t.Fatalf("before the claim: %d", s)
		}
		until(func() bool { return len(col.find("/_s/v1/server")) > 0 })
		if len(col.find("/_s/v1/server")) == 0 {
			t.Fatal("the scanner's request wasn't reported at once")
		}
		_ = rg.Flush(context.Background()) // waits for the send under way, its reply included
		if s := from("203.0.113.9", curl); s != 429 {
			t.Errorf("a tool on the flagged address: %d", s)
		}
		if s := from("203.0.113.9", browser); s != 200 {
			t.Errorf("a person behind the same office address: %d", s)
		}
		if s := from("203.0.113.9", map[string]string{"sec-fetch-dest": "document"}); s != 429 {
			t.Errorf("one added header isn't a browser: %d", s)
		}
		// A claim about an IPv6 address covers its /64, and nothing past it.
		if s := from("2001:db8:1:2:aaaa::99", curl); s != 429 {
			t.Errorf("a tool elsewhere in the flagged /64: %d", s)
		}
		if s := from("2001:db8:1:2::1", browser); s != 200 {
			t.Errorf("a person's browser on the flagged address: %d", s)
		}
		if s := from("2001:db8:1:3::1", curl); s != 200 {
			t.Errorf("the next /64: %d", s)
		}
	})
}

// rawStatus sends target exactly as written (a Go client would escape a backslash) and returns
// the status.
func rawStatus(t *testing.T, base, target string) int {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "GET "+target+" HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	return res.StatusCode
}

func TestProtections(t *testing.T) {
	t.Run("ignore case and read a backslash as a slash; exemptions stay exact", func(t *testing.T) {
		col := newTestCollector(t)
		base, _ := app(t, col, Options{Collect: Collect{NoRequests: true}, Block: &Block{Require: []string{"/api/*"}, Allow: []string{"/webhooks/*"}}}, pageOrAPI)
		for _, c := range []struct {
			why, path string
			headers   map[string]string
			want      int
		}{
			{"required", "/api/items", nil, 429},
			{"routers that ignore case serve this as /api/items", "/API/items", nil, 429},
			{"URL parsers read \\ as /", "/api%5Citems", nil, 429},
			{"both at once", "/Api%5CItems", nil, 429},
			{"an exemption needs an exact match of both forms", "/WEBHOOKS/../api/items", nil, 429},
			{"exempt", "/webhooks/stripe", map[string]string{"cookie": flaggedCookie(t)}, 200},
			{"an exemption in another case isn't one", "/WEBHOOKS/stripe", map[string]string{"cookie": flaggedCookie(t)}, 429},
		} {
			if r := get(t, base+c.path, c.headers); r.status != c.want {
				t.Errorf("%s: %s answered %d, want %d", c.why, c.path, r.status, c.want)
			}
		}
		if s := rawStatus(t, base, `/api\items`); s != 429 {
			t.Errorf(`a literal backslash: %d`, s)
		}
		if s := rawStatus(t, base, `/webhooks\..\api\items`); s != 429 {
			t.Errorf(`backslashes around an exemption: %d`, s)
		}
	})

	t.Run("skip and ignore ignore case too", func(t *testing.T) {
		col := newTestCollector(t)
		base, rg := app(t, col, Options{FlushInterval: time.Hour, Ignore: []string{"/healthz"}, Collect: Collect{Skip: []string{"/account/*"}}}, shopApp)
		session := map[string]string{"cookie": "_s=" + sidA}
		for _, p := range []string{"/ACCOUNT/settings", "/Account%5Csettings"} {
			if r := get(t, base+p, session); strings.Contains(r.body, "/_s/sdk.js") {
				t.Errorf("%s is skipped, yet tagged: %q", p, r.body)
			}
		}
		get(t, base+"/HEALTHZ", session)
		get(t, base+"/shop", session)
		_ = rg.Flush(context.Background())
		evs := allEvents(t, col)
		if len(evs) != 1 || evs[0]["url"] != "/shop" {
			t.Errorf("only /shop is summarized: %v", evs)
		}
	})
}

func TestIPv6CountsByItsSlash64(t *testing.T) {
	const block = "2001:db8:1:2::/64"
	hashOf := func(s string) string { return b64url(mac(testSecret, "visitor:"+s))[:22] }

	t.Run("pace", func(t *testing.T) {
		col := newTestCollector(t)
		base, _ := app(t, col, Options{FlushInterval: time.Hour, Block: &Block{Pace: &Pace{Documents: PaceRate{Burst: 2, PerSecond: 0.001}}}}, pageOrAPI)
		var statuses []int
		for _, a := range []string{"2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:2:ffff::3", "2001:db8:1:3::1"} {
			statuses = append(statuses, get(t, base+"/docs/"+strings.ReplaceAll(a, ":", "-"), map[string]string{"x-forwarded-for": a}).status)
		}
		// Rotating through one /64 is one visitor; the next /64 is another.
		if fmt.Sprint(statuses) != "[200 200 429 200]" {
			t.Errorf("statuses: %v", statuses)
		}
	})

	t.Run("summaries and the /_s/* visitor header", func(t *testing.T) {
		col := newTestCollector(t)
		base, rg := app(t, col, Options{FlushInterval: time.Hour}, shopApp)
		get(t, base+"/missing/a", with(tool, "x-forwarded-for", "2001:db8:1:2::1"))
		get(t, base+"/missing/b", with(tool, "x-forwarded-for", "2001:db8:1:2::2"))
		get(t, base+"/missing/c", with(tool, "x-forwarded-for", "198.51.100.4"))
		do(t, "POST", base+"/_s/v1/init", map[string]string{"content-type": "application/json", "x-forwarded-for": "2001:db8:1:2::7"}, "{}")
		_ = rg.Flush(context.Background())
		evs := allEvents(t, col)
		if len(evs) != 3 || evs[0]["visitor"] != hashOf(block) || evs[1]["visitor"] != hashOf(block) || evs[2]["visitor"] != hashOf("198.51.100.4") {
			t.Errorf("visitors: %v (want %s twice, then %s)", evs, hashOf(block), hashOf("198.51.100.4"))
		}
		init := col.find("/_s/v1/init")
		if len(init) != 1 || init[0].Header.Get("X-Reguard-Visitor") != hashOf(block)+"."+b64url(mac(testSecret, "visitor-header:"+hashOf(block)))[:16] {
			t.Errorf("visitor header: %v", init)
		}
	})

	t.Run("grace", func(t *testing.T) {
		col := newTestCollector(t)
		base, _ := app(t, col, Options{Collect: Collect{NoRequests: true}, Block: &Block{Require: []string{"/api/*"}}}, pageOrAPI)
		if r := get(t, base+"/", map[string]string{"accept": "text/html", "x-forwarded-for": "2001:db8:1:2::1"}); r.status != 200 {
			t.Fatalf("page: %d", r.status)
		}
		if r := get(t, base+"/api/items", map[string]string{"x-forwarded-for": "2001:db8:1:2::2"}); r.status != 200 {
			t.Errorf("the page's grace, from the same /64: %d", r.status)
		}
		if r := get(t, base+"/api/items", map[string]string{"x-forwarded-for": "2001:db8:1:3::2"}); r.status != 429 {
			t.Errorf("another /64 has no grace: %d", r.status)
		}
	})
}

func TestToolRequestsGoOutAtOnce(t *testing.T) {
	t.Run("a tool's request, with a session or without, goes out at once; a browser's waits for the tick", func(t *testing.T) {
		col := newTestCollector(t)
		base, _ := app(t, col, Options{FlushInterval: time.Hour}, shopApp)
		get(t, base+"/shop", with(browser, "cookie", "_s="+sidA))
		time.Sleep(100 * time.Millisecond)
		if n := len(col.find("/_s/v1/server")); n != 0 {
			t.Fatalf("a browser's request went out at once: %d batches", n)
		}
		// A session lifted into a script: a tool carrying the page's session.
		get(t, base+"/api/orders", with(tool, "cookie", "_s="+sidA))
		until(func() bool { return len(allEvents(t, col)) == 2 })
		if evs := allEvents(t, col); len(evs) != 2 || evs[1]["sid"] != sidA {
			t.Errorf("events sent at once: %v", evs)
		}
	})

	t.Run("at most twice a second", func(t *testing.T) {
		col := newTestCollector(t)
		base, _ := app(t, col, Options{FlushInterval: time.Hour}, shopApp)
		start := time.Now()
		get(t, base+"/missing/a", tool)
		until(func() bool { return len(col.find("/_s/v1/server")) == 1 })
		get(t, base+"/missing/b", tool)
		get(t, base+"/missing/c", tool)
		time.Sleep(50 * time.Millisecond)
		within := time.Since(start) < 450*time.Millisecond // else this machine is too slow to tell
		if n := len(col.find("/_s/v1/server")); within && n != 1 {
			t.Errorf("%d batches within half a second", n)
		}
		time.Sleep(time.Until(start.Add(600 * time.Millisecond)))
		get(t, base+"/missing/d", tool)
		until(func() bool { return len(allEvents(t, col)) == 4 })
		if n := len(allEvents(t, col)); n != 4 {
			t.Errorf("%d events, want all 4", n)
		}
		if n := len(col.find("/_s/v1/server")); within && n != 2 {
			t.Errorf("%d batches, want 2 (a; then b, c and d)", n)
		}
	})

	t.Run("never holds up the request", func(t *testing.T) {
		col := newSlowCollector(t, 200)
		col.set(func(c *slowCollector) { c.delay = 500 * time.Millisecond })
		base, _ := app(t, nil, Options{Collector: col.URL, FlushInterval: time.Hour}, shopApp)
		start := time.Now()
		if r := get(t, base+"/missing/a", tool); r.status != 404 {
			t.Fatalf("status %d", r.status)
		}
		if d := time.Since(start); d > 300*time.Millisecond {
			t.Errorf("the request waited %v for its summary", d)
		}
		until(func() bool { return col.sent() > 0 })
		if n := col.sent(); n != 1 {
			t.Errorf("%d batches", n)
		}
	})
}

func TestKeylessPassthroughKeepsOuterState(t *testing.T) {
	t.Run("passes through and keeps a verdict an outer instance already set", func(t *testing.T) {
		t.Setenv("REGUARD_KEY", "")
		inner := mustNew(t, Options{})
		var mu sync.Mutex
		var verdict *Verdict
		var decision *Decision
		seen := false
		handler := inner.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			verdict, decision, seen = FromRequest(r), DecisionFromRequest(r), stateOf(r.Context()) != nil
		}))
		col := newTestCollector(t)
		outer := mustNew(t, Options{Key: testKey, Collector: col.URL, Collect: Collect{NoRequests: true}, Block: &Block{DryRun: true}})
		t.Cleanup(func() { _ = outer.Close(context.Background()) })
		srv := httptest.NewServer(outer.Handler(handler))
		defer srv.Close()
		get(t, srv.URL+"/x", map[string]string{"cookie": flaggedCookie(t)})
		mu.Lock()
		if verdict == nil || !verdict.IsFlagged() || verdict.Sid != sidA || decision == nil || decision.Reason != ReasonFlagged || !decision.DryRun {
			t.Errorf("the outer instance's verdict and decision: %+v %+v", verdict, decision)
		}
		mu.Unlock()

		alone := httptest.NewServer(handler)
		defer alone.Close()
		get(t, alone.URL+"/x", map[string]string{"cookie": flaggedCookie(t)})
		mu.Lock()
		if verdict != nil || decision != nil || !seen {
			t.Errorf("alone: %+v %+v (state set: %v)", verdict, decision, seen)
		}
		mu.Unlock()
	})

	t.Run("Status().Since is when it was made, not each call's time", func(t *testing.T) {
		t.Setenv("REGUARD_KEY", "")
		before := time.Now()
		rg := mustNew(t, Options{})
		after := time.Now()
		first := rg.Status()
		time.Sleep(5 * time.Millisecond)
		second := rg.Status()
		if first.Enabled || first.Collector != HealthOff || first.Blocking != "off" || !first.Since.Equal(second.Since) || first.Since.Before(before) || first.Since.After(after) {
			t.Errorf("status %+v, then %+v (made between %v and %v)", first, second, before, after)
		}
		var none *Reguard
		a := none.Status()
		time.Sleep(5 * time.Millisecond)
		if b := none.Status(); !a.Since.Equal(b.Since) || a.Since.IsZero() || a.Enabled {
			t.Errorf("a nil Reguard: %+v, then %+v", a, b)
		}
	})
}

func TestDryRunLogSaysOneRequest(t *testing.T) {
	logs := &logSink{}
	rg := mustNew(t, Options{Key: testKey, Collector: "http://127.0.0.1:9", Collect: Collect{NoRequests: true}, Logger: logs.logger(slog.LevelInfo), Block: &Block{DryRun: true}})
	defer func() { _ = rg.Close(context.Background()) }()
	rg.mu.Lock()
	rg.dryCounts[ReasonPace] = 1
	rg.mu.Unlock()
	rg.logDryRun()
	rg.mu.Lock()
	rg.dryCounts[ReasonFlagged], rg.dryCounts[ReasonPace] = 2, 1
	rg.mu.Unlock()
	rg.logDryRun()
	want := "INFO reguard: dry run: would have answered 1 request in the last minute (pace 1)\n" +
		"INFO reguard: dry run: would have answered 3 requests in the last minute (flagged 2, pace 1)"
	if got := logs.String(); got != want {
		t.Errorf("log:\n%s\nwant:\n%s", got, want)
	}
}

func TestVerdictVisitorInJSON(t *testing.T) {
	now := time.Now().UnixMilli()
	// The signed payload names the visitor "vid"; a "visitor" there is nothing to verifyVerdict.
	if v := verifyVerdict(testSecret, signed(t, payload(map[string]any{"visitor": vidA})), "shop", sidA, true, now); v == nil || v.Visitor != "" {
		t.Errorf(`a payload's "visitor": %+v`, v)
	}
	// In JSON, a verdict says "visitor", as the docs and the other SDKs have it, and reads back.
	v := verifyVerdict(testSecret, signed(t, payload(map[string]any{"vid": vidA})), "shop", sidA, true, now)
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(b, &fields); err != nil || fields["visitor"] != vidA || fields["vid"] != nil {
		t.Errorf("JSON: %s", b)
	}
	var back Verdict
	if err := json.Unmarshal(b, &back); err != nil || back.Visitor != vidA {
		t.Errorf("read back: %+v (%v)", back, err)
	}
}

func TestScriptThroughTheProxyStaysCompressed(t *testing.T) {
	script := "/* reguard */" + strings.Repeat("x", 5000)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(script))
	_ = zw.Close()
	brotli := []byte("\x1b\x87\x13\x00 brotli bytes, passed on as they came") // opaque here: never decoded
	var mu sync.Mutex
	var asked []string
	col := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ae := r.Header.Get("Accept-Encoding")
		mu.Lock()
		asked = append(asked, ae)
		mu.Unlock()
		h := w.Header()
		h.Set("Content-Type", "text/javascript; charset=utf-8")
		h.Set("Vary", "Accept-Encoding")
		h.Set("Etag", `W/"release-1"`)
		body := []byte(script)
		switch {
		case strings.Contains(ae, "br"):
			h.Set("Content-Encoding", "br")
			body = brotli
		case strings.Contains(ae, "gzip"):
			h.Set("Content-Encoding", "gzip")
			body = gz.Bytes()
		}
		h.Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	}))
	defer col.Close()
	rg := mustNew(t, Options{Key: testKey, Collector: col.URL, Collect: Collect{NoRequests: true}})
	srv := httptest.NewServer(rg.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("the app never sees /_s/*") })))
	defer srv.Close()
	fetch := func(method, acceptEncoding string) (*http.Response, []byte) {
		t.Helper()
		h := map[string]string{}
		if acceptEncoding != "" {
			h["accept-encoding"] = acceptEncoding
		}
		res := send(t, plainClient, srv.URL, method, "/_s/sdk.js", h) // plainClient neither asks for nor decodes an encoding
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return res, b
	}
	lastAsked := func() string {
		mu.Lock()
		defer mu.Unlock()
		return asked[len(asked)-1]
	}

	res, body := fetch("GET", "gzip, deflate")
	if lastAsked() != "gzip, deflate" || res.Header.Get("Content-Encoding") != "gzip" || !bytes.Equal(body, gz.Bytes()) || res.Header.Get("Content-Length") != strconv.Itoa(gz.Len()) || res.Header.Get("Vary") != "Accept-Encoding" {
		t.Errorf("gzip: asked %q, got %v, %d bytes", lastAsked(), res.Header, len(body))
	}
	if zr, err := gzip.NewReader(bytes.NewReader(body)); err != nil {
		t.Error(err)
	} else if plain, _ := io.ReadAll(zr); string(plain) != script {
		t.Error("gzip: not the script")
	}
	res, body = fetch("GET", "gzip, deflate, br, zstd")
	if lastAsked() != "gzip, deflate, br, zstd" || res.Header.Get("Content-Encoding") != "br" || !bytes.Equal(body, brotli) {
		t.Errorf("br: asked %q, got %v %q", lastAsked(), res.Header, body)
	}
	res, body = fetch("HEAD", "gzip, deflate, br")
	if res.StatusCode != 200 || res.Header.Get("Content-Encoding") != "br" || len(body) != 0 {
		t.Errorf("HEAD: %d %v %q", res.StatusCode, res.Header, body)
	}
	// A browser that accepts no encoding gets the script as it is.
	for _, ae := range []string{"identity", ""} {
		res, body = fetch("GET", ae)
		if res.Header.Get("Content-Encoding") != "" || string(body) != script {
			t.Errorf("Accept-Encoding %q: asked %q, got %v, %d bytes", ae, lastAsked(), res.Header, len(body))
		}
	}
}

func TestFreshIsHalfTheMaxAgeAtLeastFive(t *testing.T) {
	// As the Node SDK computes it: max(5, floor(maxAge / 2 s)). The floor keeps a page from asking
	// for a new verdict more than every 5 seconds; a shorter max age leans on the refresh allowance.
	for _, c := range []struct {
		maxAge time.Duration
		want   string
	}{{time.Second, "5"}, {2 * time.Second, "5"}, {11 * time.Second, "5"}, {12 * time.Second, "6"}, {time.Minute, "30"}, {10 * time.Minute, "300"}} {
		rg := mustNew(t, Options{Key: testKey, Collector: "http://127.0.0.1:9", Collect: Collect{NoRequests: true}, Block: &Block{Require: []string{"/api/*"}, RequireMaxAge: c.maxAge}})
		if tag := string(rg.ScriptTag("")); !strings.Contains(tag, ` data-fresh="`+c.want+`"`) {
			t.Errorf("RequireMaxAge %v: %s, want data-fresh=%q", c.maxAge, tag, c.want)
		}
	}
}
