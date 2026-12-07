package reguard

// Behavior, mirroring packages/node/test/reguard.test.ts: serving /_s/*, the tag, verdicts,
// blocking, Require, summaries, collect, pace, source maps, and the net/http specifics.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testSecret = "test-secret_abc"
	testKey    = "rgk.shop.v1." + testSecret
	testTag    = `<script async src="/_s/sdk.js" data-site="shop"></script>`
	page       = "<!doctype html><html><head><title>Shop</title></head><body>Hello</body></html>"
)

var sidA = strings.Repeat("a", 24)

func signed(t *testing.T, p map[string]any) string {
	t.Helper()
	body, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	b := b64url(body)
	return "v1." + b + "." + b64url(mac(testSecret, "v1."+b))
}

func payload(over map[string]any) map[string]any {
	p := map[string]any{
		"v": 1, "sid": sidA, "site": "shop", "outcome": "insufficient_evidence",
		"claims": []map[string]string{{"rule": "extraction.claim.session_lifted_plus_enumeration", "label": "unauthorized_extraction", "stage": "candidate"}},
		"exp":    time.Now().UnixMilli() + 60_000,
	}
	for k, v := range over {
		p[k] = v
	}
	return p
}

func flaggedCookie(t *testing.T) string { return "_s=" + sidA + "; _sv=" + signed(t, payload(nil)) }

func freshCookie(t *testing.T, sid string) string {
	return "_s=" + sid + "; _sv=" + signed(t, payload(map[string]any{"sid": sid, "claims": []any{}, "exp": time.Now().UnixMilli() + 10*60_000}))
}

// testCollector stands in for api.reguard.site and records what reaches it.
type testCollector struct {
	*httptest.Server
	mu          sync.Mutex
	seen        []seenRequest
	serverReply any
	serverCode  int
}

func newTestCollector(t *testing.T) *testCollector {
	c := &testCollector{}
	c.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.seen = append(c.seen, seenRequest{Method: r.Method, URL: r.URL.RequestURI(), Header: r.Header.Clone(), Body: string(body)})
		reply, code := c.serverReply, c.serverCode
		c.mu.Unlock()
		switch {
		case r.URL.Path == "/_s/sdk.js":
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			w.Header().Set("Cache-Control", "public, max-age=300")
			_, _ = w.Write([]byte("/* reguard "))
			w.(http.Flusher).Flush()
			time.Sleep(5 * time.Millisecond) // arrives in two pieces
			_, _ = w.Write([]byte("sdk */"))
		case r.URL.Path == "/_s/v1/server" && reply != nil:
			if code == 0 {
				code = 200
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(reply)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Add("Set-Cookie", "a=1; Path=/")
			w.Header().Add("Set-Cookie", "b=2; Path=/")
			if strings.HasPrefix(r.URL.Path, "/_s/v1/init") {
				w.WriteHeader(200)
			} else {
				w.WriteHeader(202)
			}
			_, _ = fmt.Fprintf(w, `{"echoed":%d}`, len(body))
		}
	}))
	t.Cleanup(c.Close)
	return c
}

// answer sets how /_s/v1/server answers from now on.
func (c *testCollector) answer(code int, reply any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.serverCode, c.serverReply = code, reply
}

func (c *testCollector) find(path string) []seenRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []seenRequest
	for _, s := range c.seen {
		if s.URL == path || strings.HasPrefix(s.URL, path+"?") {
			out = append(out, s)
		}
	}
	return out
}

func (c *testCollector) batches(t *testing.T) []serverBatchJSON {
	var out []serverBatchJSON
	for _, s := range c.find("/_s/v1/server") {
		var b serverBatchJSON
		if err := json.Unmarshal([]byte(s.Body), &b); err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

type serverBatchJSON struct {
	Site    string            `json:"site"`
	Collect map[string]any    `json:"collect"`
	Events  []json.RawMessage `json:"events"`
}

func (b serverBatchJSON) events(t *testing.T) []map[string]any {
	var out []map[string]any
	for _, raw := range b.Events {
		var e map[string]any
		if err := json.Unmarshal(raw, &e); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

func allEvents(t *testing.T, c *testCollector) []map[string]any {
	var out []map[string]any
	for _, b := range c.batches(t) {
		out = append(out, b.events(t)...)
	}
	return out
}

// mustNew is New for options a test knows are right.
func mustNew(t *testing.T, opts Options) *Reguard {
	t.Helper()
	if opts.Logger == nil {
		opts.Logger = quiet
	}
	rg, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return rg
}

// quiet is a logger that drops everything (tests that read the log make their own).
var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// app serves handler behind the middleware; it returns the base URL and the middleware.
func app(t *testing.T, col *testCollector, opts Options, handler http.HandlerFunc) (string, *Reguard) {
	t.Helper()
	if opts.Key == "" {
		opts.Key = testKey
	}
	if opts.Collector == "" {
		opts.Collector = col.URL
	}
	rg := mustNew(t, opts)
	srv := httptest.NewServer(rg.Handler(handler))
	t.Cleanup(func() {
		srv.Close()
		_ = rg.Close(context.Background())
	})
	return srv.URL, rg
}

func htmlPage(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		_, _ = w.Write([]byte(body))
	}
}

type resp struct {
	status int
	header http.Header
	body   string
}

func do(t *testing.T, method, url string, headers map[string]string, body string) resp {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := plainClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, res.Header, string(b)}
}

func get(t *testing.T, url string, headers map[string]string) resp {
	return do(t, "GET", url, headers, "")
}

func until(ok func() bool) {
	for i := 0; i < 80 && !ok(); i++ {
		time.Sleep(25 * time.Millisecond)
	}
}

// chrome is a current Chrome's user agent.
const chrome = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36"

// browser is a person's browser navigating: its user agent, Accept-Language and fetch metadata
// (one added header doesn't make a browser).
var browser = map[string]string{"user-agent": chrome, "accept-language": "en-US,en;q=0.9", "sec-fetch-dest": "document", "sec-fetch-mode": "navigate", "accept": "text/html"}

// with is headers plus more headers.
func with(h map[string]string, more ...string) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		out[k] = v
	}
	for i := 0; i+1 < len(more); i += 2 {
		out[more[i]] = more[i+1]
	}
	return out
}

// logSink is a slog.Handler that keeps each line as "LEVEL message" (the background sender's
// lines too).
type logSink struct {
	level slog.Level
	mu    sync.Mutex
	lines []string
}

func (s *logSink) Enabled(_ context.Context, l slog.Level) bool { return l >= s.level }

func (s *logSink) Handle(_ context.Context, r slog.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, r.Level.String()+" "+r.Message)
	return nil
}

func (s *logSink) WithAttrs([]slog.Attr) slog.Handler { return s }
func (s *logSink) WithGroup(string) slog.Handler      { return s }

func (s *logSink) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.lines, "\n")
}

// logger is a logger writing here, showing level and above.
func (s *logSink) logger(level slog.Level) *slog.Logger {
	s.level = level
	return slog.New(s)
}

// ---------------------------------------------------------------------------------------------

func TestServingReguardPaths(t *testing.T) {
	col := newTestCollector(t)
	base, _ := app(t, col, Options{}, func(w http.ResponseWriter, r *http.Request) { t.Error("the app never sees /_s/*") })

	r := get(t, base+"/_s/sdk.js", nil)
	if r.status != 200 || !strings.Contains(r.header.Get("Content-Type"), "text/javascript") || r.header.Get("Cache-Control") != "public, max-age=300" || r.body != "/* reguard sdk */" {
		t.Fatalf("script: %d %v %q", r.status, r.header, r.body)
	}

	body := `{"v":1,"site":"shop","path":"/","deviceId":"d","pad":"` + strings.Repeat("x", 70_000) + `"}`
	r = do(t, "POST", base+"/_s/v1/init?x=1", map[string]string{
		"content-type":      "application/json",
		"cookie":            "app_session=SECRET; _s=" + strings.Repeat("b", 24) + "; theme=dark",
		"authorization":     "Bearer app-token",
		"x-forwarded-for":   "203.0.113.9",
		"x-real-ip":         "203.0.113.9",
		"cf-connecting-ip":  "203.0.113.9",
		"forwarded":         "for=203.0.113.9",
		"referer":           "http://shop.example/orders/12345?token=abc",
		"x-reguard-visitor": "spoofed.AAAAAAAAAAAAAAAA",
		"x-reguard-site":    "other.AAAAAAAAAAAAAAAA",
	}, body)
	if r.status != 200 || r.body != fmt.Sprintf(`{"echoed":%d}`, len(body)) {
		t.Fatalf("init: %d %q", r.status, r.body)
	}
	if got := r.header.Values("Set-Cookie"); len(got) != 2 || got[0] != "a=1; Path=/" || got[1] != "b=2; Path=/" {
		t.Errorf("set-cookie: %v", got)
	}
	seen := col.find("/_s/v1/init")
	if len(seen) != 1 {
		t.Fatalf("init reached the collector %d times", len(seen))
	}
	got := seen[0]
	h := got.Header
	hash := visitorHash(testSecret, "203.0.113.9")
	checks := map[string]bool{
		"POST":                     got.Method == "POST",
		"body intact":              got.Body == body,
		"content-type":             h.Get("Content-Type") == "application/json",
		"only Reguard's cookie":    h.Get("Cookie") == "_s="+strings.Repeat("b", 24),
		"no authorization":         h.Get("Authorization") == "",
		"signed visitor hash":      h.Get("X-Reguard-Visitor") == hash+"."+b64url(mac(testSecret, "visitor-header:"+hash))[:16],
		"referer cut to origin":    h.Get("Referer") == "http://shop.example/",
		"signed site tag":          h.Get("X-Reguard-Site") == "shop."+b64url(mac(testSecret, "prefix:shop"))[:16],
		"no address anywhere":      !strings.Contains(fmt.Sprint(h), "203.0.113.9"),
		"never the key":            !strings.Contains(fmt.Sprint(h), testSecret),
		"no address headers":       h.Get("X-Forwarded-For") == "" && h.Get("X-Real-Ip") == "" && h.Get("Cf-Connecting-Ip") == "" && h.Get("Forwarded") == "",
		"no visitor-sent reguard*": !strings.Contains(fmt.Sprint(h), "spoofed") && !strings.Contains(fmt.Sprint(h), "other.AAAA"),
	}
	for what, ok := range checks {
		if !ok {
			t.Errorf("%s: %v", what, h)
		}
	}
}

func TestProxyFailures(t *testing.T) {
	rg := mustNew(t, Options{Key: testKey, Collector: "http://127.0.0.1:9", Collect: Collect{NoRequests: true}})
	srv := httptest.NewServer(rg.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("app")) })))
	defer srv.Close()
	if r := get(t, srv.URL+"/_s/sdk.js", nil); r.status != 502 {
		t.Errorf("unreachable: %d", r.status)
	}
	col := newTestCollector(t)
	base, _ := app(t, col, Options{Collect: Collect{NoRequests: true}}, nil)
	if r := do(t, "POST", base+"/_s/v1/beacon", nil, strings.Repeat("x", proxyBodyLimit+1)); r.status != 413 {
		t.Errorf("over 1 MiB: %d", r.status)
	}
	if len(col.find("/_s/v1/beacon")) != 0 {
		t.Error("an oversized body reached the collector")
	}
}

func TestTag(t *testing.T) {
	col := newTestCollector(t)
	base, _ := app(t, col, Options{}, htmlPage(page))
	r := get(t, base, nil)
	want := `<!doctype html><html><head>` + testTag + `<title>Shop</title></head><body>Hello</body></html>`
	if r.body != want || (r.header.Get("Content-Length") != "" && r.header.Get("Content-Length") != fmt.Sprint(len(want))) {
		t.Fatalf("got %q (content-length %s)", r.body, r.header.Get("Content-Length"))
	}

	// Streamed in pieces, split anywhere, non-UTF-8 bytes intact.
	base, _ = app(t, col, Options{}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=iso-8859-1")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("<!doctype html><html><he"))
		_, _ = w.Write([]byte{0x61, 0x64, 0x20, 0x6c, 0x61, 0x6e, 0x67, 0x3d, 0x22, 0x66, 0x72, 0x22, 0x3e})
		_, _ = w.Write([]byte{0x3c, 0x74, 0x69, 0x74, 0x6c, 0x65, 0x3e, 0x43, 0x61, 0x66, 0xe9})
		w.(http.Flusher).Flush()
		time.Sleep(5 * time.Millisecond)
		_, _ = w.Write([]byte("</title></head><body>ok</body></html>"))
	})
	r = get(t, base, nil)
	expected := append(append([]byte(`<!doctype html><html><head lang="fr">`+testTag+`<title>Caf`), 0xe9), []byte("</title></head><body>ok</body></html>")...)
	if !bytes.Equal([]byte(r.body), expected) {
		t.Fatalf("streamed: %q", r.body)
	}

	// Already tagged, not HTML, compressed: untouched.
	present := `<!doctype html><html><head><script async src="https://api.reguard.site/_s/sdk.js" data-site="shop"></script></head><body></body></html>`
	base, _ = app(t, col, Options{}, htmlPage(present))
	if r := get(t, base, nil); r.body != present {
		t.Errorf("already tagged: %q", r.body)
	}
	base, _ = app(t, col, Options{}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"head":"<head>"}`))
	})
	if r := get(t, base, nil); r.body != `{"head":"<head>"}` {
		t.Errorf("json: %q", r.body)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(page))
	_ = zw.Close()
	base, _ = app(t, col, Options{}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(gz.Bytes())
	})
	if r := get(t, base, nil); r.body != gz.String() {
		t.Errorf("compressed response changed")
	}

	// Off.
	base, _ = app(t, col, Options{NoInject: true}, htmlPage(page))
	if r := get(t, base, nil); strings.Contains(r.body, "/_s/sdk.js") {
		t.Errorf("NoInject: %q", r.body)
	}

	// A page with no Content-Type (html/template, plain Write): typed like net/http does, then tagged.
	base, _ = app(t, col, Options{}, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<!doctype html><html><head><title>T</title></head><body>"))
		_, _ = w.Write([]byte(strings.Repeat("x", 600) + "</body></html>"))
	})
	r = get(t, base, nil)
	if !strings.Contains(r.body, "<head>"+testTag+"<title>T</title>") || !strings.HasPrefix(r.header.Get("Content-Type"), "text/html") {
		t.Errorf("sniffed page: %s %q", r.header.Get("Content-Type"), r.body[:80])
	}
	// ... and a sniffed non-page is left alone.
	base, _ = app(t, col, Options{}, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("plain <head> text")) })
	if r := get(t, base, nil); r.body != "plain <head> text" {
		t.Errorf("sniffed text: %q", r.body)
	}
}

func TestHeadNoContentNotModified(t *testing.T) {
	col := newTestCollector(t)
	for _, code := range []int{204, 304} {
		code := code
		base, _ := app(t, col, Options{}, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(code)
		})
		if r := get(t, base, nil); r.status != code || r.body != "" {
			t.Errorf("%d: %d %q", code, r.status, r.body)
		}
	}
	base, _ := app(t, col, Options{}, htmlPage(page))
	if r := do(t, "HEAD", base, nil, ""); r.status != 200 || r.body != "" || r.header.Get("Content-Length") != fmt.Sprint(len(page)) {
		t.Errorf("HEAD: %d %q %v", r.status, r.body, r.header)
	}
}

func TestVerdicts(t *testing.T) {
	col := newTestCollector(t)
	var got []*Verdict
	var mu sync.Mutex
	base, _ := app(t, col, Options{}, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, FromRequest(r), FromContext(r.Context()))
		mu.Unlock()
	})
	get(t, base, map[string]string{"cookie": flaggedCookie(t)})
	if len(got) != 2 || got[0] == nil || got[0].Sid != sidA || !got[0].IsFlagged() || got[0].Flagged([]Label{LabelReverseEngineering}, "") || got[0] != got[1] {
		t.Fatalf("verified verdict: %+v", got)
	}
	if got[0].Flagged(nil, "alert") {
		t.Error("a candidate claim isn't an alert")
	}
	got = nil
	get(t, base, map[string]string{"cookie": "_s=" + sidA + "; _sv=v1.forged.sig"})
	get(t, base, nil)
	get(t, base, map[string]string{"cookie": "_s=other; _sv=" + signed(t, payload(nil))})
	for i, v := range got {
		if v != nil {
			t.Errorf("verdict %d should be nil: %+v", i, v)
		}
	}
	var nilVerdict *Verdict
	if nilVerdict.IsFlagged() || FromRequest(nil) != nil {
		t.Error("nil verdicts are never flagged")
	}
}

func pageOrAPI(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
		return
	}
	w.Header().Set("Content-Type", "text/html")
	_, _ = w.Write([]byte("<html><head></head><body>the real page</body></html>"))
}

func TestBlocking(t *testing.T) {
	col := newTestCollector(t)
	base, _ := app(t, col, Options{Block: &Block{}}, pageOrAPI)
	cookie := flaggedCookie(t)
	r := get(t, base+"/api/answers", map[string]string{"cookie": cookie, "accept": "application/json"})
	if r.status != 403 || r.header.Get("Retry-After") != "" || !strings.Contains(r.body, `"error"`) {
		t.Fatalf("api: %d %v %q", r.status, r.header, r.body)
	}
	r = get(t, base, map[string]string{"cookie": cookie, "accept": "text/html,application/xhtml+xml", "sec-fetch-dest": "document"})
	if r.status != 403 || !strings.Contains(r.header.Get("Content-Type"), "text/html") || !strings.Contains(r.header.Get("Content-Security-Policy"), "style-src 'sha256-") ||
		!strings.Contains(r.body, "This visit was blocked") || strings.Contains(r.body, "Reguard") || // it speaks for the site, never for us
		strings.Contains(r.body, "the real page") || strings.Contains(r.body, "/_s/sdk.js") { // the block page doesn't restart the script
		t.Fatalf("document: %d %v %q", r.status, r.header, r.body)
	}
	if r := get(t, base, nil); r.status != 200 {
		t.Errorf("unflagged visitor: %d", r.status)
	}
	if r := get(t, base+"/_s/sdk.js", map[string]string{"cookie": cookie}); r.status != 200 {
		t.Errorf("/_s/* blocked: %d", r.status)
	}
	base, _ = app(t, col, Options{Block: &Block{Labels: []Label{LabelReverseEngineering}}}, pageOrAPI)
	if r := get(t, base, map[string]string{"cookie": cookie}); r.status != 200 {
		t.Errorf("labels: %d", r.status)
	}
	base, _ = app(t, col, Options{Block: &Block{Labels: []Label{LabelUnauthorizedExtraction}, Status: 429}}, pageOrAPI)
	if r := get(t, base, map[string]string{"cookie": cookie}); r.status != 429 || r.header.Get("Retry-After") != "120" {
		t.Errorf("status: %d %v", r.status, r.header)
	}
	base, _ = app(t, col, Options{Block: &Block{MinStage: "alert"}}, pageOrAPI)
	if r := get(t, base, map[string]string{"cookie": cookie}); r.status != 200 {
		t.Errorf("min stage alert blocked a candidate claim: %d", r.status)
	}
}

func TestBlockingWithoutTheBrowser(t *testing.T) {
	col := newTestCollector(t)
	sid := strings.Repeat("b", 24)
	claim := map[string]string{"rule": "exploration.claim.crawler_plus_enumeration", "label": "automated_exploration", "stage": "candidate"}
	visitor := visitorHash(testSecret, "203.0.113.40") // visitor flags never apply to your own network
	public := map[string]string{"x-forwarded-for": "203.0.113.40"}
	col.serverReply = map[string]any{"applied": 1, "flagged": map[string]any{
		"sessions": []any{map[string]any{"sid": sid, "claims": []any{claim}}, map[string]any{"sid": 5, "claims": []any{claim}}},
		"visitors": []any{map[string]any{"visitor": visitor, "claims": []any{claim}}, map[string]any{"visitor": "x", "claims": "nope"}},
	}}
	base, _ := app(t, col, Options{Block: &Block{}, FlushInterval: 20 * time.Millisecond}, pageOrAPI)
	if r := get(t, base+"/api/items", map[string]string{"cookie": "_s=" + sid}); r.status != 200 {
		t.Fatalf("reported, not yet flagged: %d", r.status)
	}
	until(func() bool { return len(col.find("/_s/v1/server")) > 0 })
	time.Sleep(50 * time.Millisecond)
	if r := get(t, base+"/api/items", map[string]string{"cookie": "_s=" + sid}); r.status != 403 {
		t.Errorf("flagged session: %d", r.status)
	}
	if r := get(t, base+"/api/items", public); r.status != 403 {
		t.Errorf("same visitor without a cookie: %d", r.status)
	}
	if r := get(t, base+"/api/items", nil); r.status != 200 {
		t.Errorf("an internal request is never visitor-flagged: %d", r.status)
	}
	if r := get(t, base+"/_s/sdk.js", nil); r.status != 200 {
		t.Errorf("/_s/*: %d", r.status)
	}
	// Someone else behind the same address, with a live clean session: not blocked.
	if r := get(t, base+"/api/items", map[string]string{"cookie": freshCookie(t, strings.Repeat("c", 24)), "x-forwarded-for": "203.0.113.40"}); r.status != 200 {
		t.Errorf("neighbour: %d", r.status)
	}
	narrow, _ := app(t, col, Options{Block: &Block{Labels: []Label{LabelReverseEngineering}}, FlushInterval: 20 * time.Millisecond}, pageOrAPI)
	if r := get(t, narrow+"/api/items", map[string]string{"cookie": "_s=" + sid}); r.status != 200 {
		t.Errorf("narrow labels: %d", r.status)
	}
}

func TestRequire(t *testing.T) {
	col := newTestCollector(t)
	base, _ := app(t, col, Options{Block: &Block{Require: []string{"/api/*"}, RequireGraceRequests: 2, RequireRefreshRequests: 5}}, pageOrAPI)
	expect := func(what string, r resp, code int) {
		t.Helper()
		if r.status != code {
			t.Errorf("%s: %d, want %d", what, r.status, code)
		}
	}
	expect("never ran the page", get(t, base+"/api/items", nil), 429)
	expect("page", get(t, base, map[string]string{"accept": "text/html"}), 200)
	expect("grace 1", get(t, base+"/api/items", nil), 200)
	expect("grace 2", get(t, base+"/api/items", nil), 200)
	expect("grace spent", get(t, base+"/api/items", nil), 429)
	expect("fresh verdict", get(t, base+"/api/items", map[string]string{"cookie": freshCookie(t, sidA)}), 200)
	stale := "_s=" + sidA + "; _sv=" + signed(t, payload(map[string]any{"claims": []any{}, "exp": time.Now().UnixMilli() + 10*60_000 - 61_000}))
	for i := 0; i < 5; i++ {
		expect("refresh grace", get(t, base+"/api/items", map[string]string{"cookie": stale}), 200)
	}
	expect("a lifted verdict ages out", get(t, base+"/api/items", map[string]string{"cookie": stale}), 429)
	expect("other routes", get(t, base+"/other", nil), 200)
}

func TestRequireRedirectOpensNoGrace(t *testing.T) {
	col := newTestCollector(t)
	base, _ := app(t, col, Options{Block: &Block{Require: []string{"/api/*"}, RequireGracePages: 1}}, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/go":
			w.Header().Set("Location", "/")
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(302)
			_, _ = w.Write([]byte("<p>Found. Redirecting to /</p>"))
		case strings.HasPrefix(r.URL.Path, "/api/"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("<html><head></head><body>page</body></html>"))
		}
	})
	nav := map[string]string{"accept": "text/html", "sec-fetch-dest": "document"}
	if r := get(t, base+"/go", nav); r.status != 302 {
		t.Fatalf("redirect: %d", r.status)
	}
	if r := get(t, base+"/api/items", nil); r.status != 429 {
		t.Errorf("the redirect opened a grace: %d", r.status)
	}
	if r := get(t, base, nav); r.status != 200 {
		t.Errorf("page: %d", r.status)
	}
	if r := get(t, base+"/api/items", nil); r.status != 200 {
		t.Errorf("its grace: %d", r.status)
	}
}

func TestRequireGracePages(t *testing.T) {
	col := newTestCollector(t)
	base, _ := app(t, col, Options{Block: &Block{Require: []string{"/api/*"}, RequireGracePages: 2}}, pageOrAPI)
	pg := func() int { return get(t, base, map[string]string{"accept": "text/html"}).status }
	api := func(cookie string) int {
		h := map[string]string{}
		if cookie != "" {
			h["cookie"] = cookie
		}
		return get(t, base+"/api/items", h).status
	}
	for i := 0; i < 2; i++ {
		if pg() != 200 || api("") != 200 {
			t.Fatalf("page %d: grace expected", i+1)
		}
	}
	if pg() != 200 || api("") != 429 {
		t.Error("page 3 without a report should open no grace")
	}
	if api(freshCookie(t, sidA)) != 200 || pg() != 200 || api("") != 200 {
		t.Error("a live script should reset the count")
	}
}

func TestSummaries(t *testing.T) {
	col := newTestCollector(t)
	base, rg := app(t, col, Options{FlushInterval: time.Hour}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"answer":42}`))
	})
	get(t, base+"/api/answers?email=someone%40example.com&page=2", map[string]string{"cookie": "_s=" + sidA})
	_ = rg.Flush(context.Background())
	posts := col.find("/_s/v1/server")
	if len(posts) != 1 || posts[0].Header.Get("Authorization") != "Bearer "+testKey || strings.Contains(posts[0].Body, "someone") || strings.Contains(posts[0].Body, "example.com") {
		t.Fatalf("batch: %+v", posts)
	}
	evs := allEvents(t, col)
	if len(evs) != 1 || evs[0]["sid"] != sidA || evs[0]["url"] != "/api/answers?email=&page=" {
		t.Errorf("events: %v", evs)
	}
}

func TestSummariesCaptureWhatTheHandlerRead(t *testing.T) {
	col := newTestCollector(t)
	base, rg := app(t, col, Options{FlushInterval: time.Hour}, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/read" {
			_, _ = io.ReadAll(r.Body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	})
	body := `{"q":"x' OR 1=1 --","page":3}`
	do(t, "POST", base+"/api/read", map[string]string{"cookie": "_s=" + sidA, "content-type": "application/json"}, body)
	do(t, "POST", base+"/api/unread", map[string]string{"cookie": "_s=" + sidA, "content-type": "application/json"}, body)
	_ = rg.Flush(context.Background())
	evs := allEvents(t, col)
	if len(evs) != 2 {
		t.Fatalf("events: %v", evs)
	}
	read := evs[0]["exchange"].(map[string]any)
	params := read["params"].(map[string]any)
	q, _ := params["body.q"].(map[string]any)
	if q == nil || q["strong"] != true || read["pageValue"] != 3.0 || strings.Contains(fmt.Sprint(evs), "OR 1=1") {
		t.Errorf("read body: %v", read)
	}
	unread := evs[1]["exchange"].(map[string]any)
	if len(unread["params"].(map[string]any)) != 0 || unread["requestBytes"] != float64(len(body)) {
		t.Errorf("unread body: %v", unread)
	}
}

func shopApp(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"id":1},{"id":2}]`))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.URL.Path == "/.env" || r.URL.Path == "/robots.txt" || strings.HasPrefix(r.URL.Path, "/missing") {
		w.WriteHeader(404)
	}
	_, _ = w.Write([]byte("<!doctype html><html><head><title>Shop</title></head><body>page</body></html>"))
}

var tool = map[string]string{"user-agent": "python-requests/2.32.3"}

func TestCollect(t *testing.T) {
	session := map[string]string{"cookie": "_s=" + sidA}
	t.Run("defaults", func(t *testing.T) {
		col := newTestCollector(t)
		base, rg := app(t, col, Options{FlushInterval: time.Hour}, shopApp)
		if r := get(t, base+"/orders/12345", nil); !strings.Contains(r.body, testTag) {
			t.Errorf("tag: %q", r.body)
		}
		get(t, base+"/api/orders/12345?email=a%40b.c", session)
		get(t, base+"/missing/thing", tool)
		_ = rg.Flush(context.Background())
		// A tool's request goes out at once, so the events can span batches.
		b := col.batches(t)
		if len(b) == 0 {
			t.Fatal("no batch")
		}
		for _, batch := range b {
			if fmt.Sprint(batch.Collect) != "map[addresses:hashed behavior:true pages:masked]" {
				t.Fatalf("batches: %+v", b)
			}
		}
		var api, cookieless map[string]any
		for _, e := range allEvents(t, col) {
			if e["sid"] != nil {
				api = e
			} else {
				cookieless = e
			}
		}
		if api["url"] != "/api/orders/:n?email=" || len(api["item"].(string)) != 16 || api["traits"] != nil || api["exchange"].(map[string]any)["endpoint"] != "/api/orders/:n" {
			t.Errorf("api event: %v", api)
		}
		if cookieless == nil || len(cookieless["visitor"].(string)) != 22 {
			t.Errorf("cookieless event: %v", cookieless)
		}
	})
	t.Run("pages hashed", func(t *testing.T) {
		col := newTestCollector(t)
		base, rg := app(t, col, Options{FlushInterval: time.Hour, Collect: Collect{Pages: "hashed"}}, shopApp)
		if r := get(t, base+"/orders/12345", nil); !strings.Contains(r.body, ` data-pages="hashed"`) {
			t.Errorf("tag: %q", r.body)
		}
		get(t, base+"/api/orders/12345?email=a%40b.c", session)
		get(t, base+"/.env", tool)
		get(t, base+"/robots.txt", tool)
		_ = rg.Flush(context.Background())
		posts := col.find("/_s/v1/server")
		if len(posts) == 0 {
			t.Fatal("no batch")
		}
		for _, post := range posts {
			if strings.Contains(post.Body, "orders") || strings.Contains(post.Body, "12345") || strings.Contains(post.Body, "email=") {
				t.Fatalf("batch: %v", posts)
			}
		}
		for _, e := range allEvents(t, col) {
			traits, _ := e["traits"].(map[string]any)
			switch {
			case e["sid"] != nil && traits["kind"] == "api":
				ex := e["exchange"].(map[string]any)
				if e["url"] != "" || !strings.HasPrefix(ex["endpoint"].(string), "~") || len(ex["item"].(string)) != 16 {
					t.Errorf("api: %v", e)
				}
			case traits["family"] != nil:
				if fmt.Sprint(traits) != "map[family:.env kind:static]" {
					t.Errorf("family: %v", traits)
				}
			case traits["discovery"] != nil:
				if fmt.Sprint(traits) != "map[discovery:/robots.txt kind:static]" {
					t.Errorf("discovery: %v", traits)
				}
			}
		}
	})
	t.Run("pages off", func(t *testing.T) {
		col := newTestCollector(t)
		base, rg := app(t, col, Options{FlushInterval: time.Hour, Collect: Collect{Pages: "off"}}, shopApp)
		get(t, base+"/api/orders/12345", session)
		get(t, base+"/orders/777", session)
		_ = rg.Flush(context.Background())
		evs := allEvents(t, col)
		if len(evs) != 2 {
			t.Fatalf("events: %v", evs)
		}
		for _, e := range evs {
			if e["url"] != "" || e["item"] != nil || e["traits"] == nil {
				t.Errorf("event: %v", e)
			}
			if ex, ok := e["exchange"].(map[string]any); ok && (ex["endpoint"] != "" || ex["item"] != nil) {
				t.Errorf("exchange: %v", ex)
			}
		}
	})
	t.Run("addresses off", func(t *testing.T) {
		col := newTestCollector(t)
		base, rg := app(t, col, Options{FlushInterval: time.Hour, Collect: Collect{Addresses: "off"}}, shopApp)
		if r := get(t, base, nil); !strings.Contains(r.body, ` data-addresses="off"`) {
			t.Errorf("tag: %q", r.body)
		}
		get(t, base+"/api/orders", map[string]string{"cookie": "_s=" + sidA, "x-forwarded-for": "203.0.113.9"})
		get(t, base+"/missing/thing", map[string]string{"user-agent": "python-requests/2.32.3", "x-forwarded-for": "203.0.113.9"})
		do(t, "POST", base+"/_s/v1/init", map[string]string{"content-type": "application/json", "x-forwarded-for": "203.0.113.9"}, "{}")
		_ = rg.Flush(context.Background())
		evs := allEvents(t, col)
		if len(evs) != 1 || evs[0]["sid"] != sidA || evs[0]["visitor"] != nil || strings.Contains(fmt.Sprint(evs), "203.0.113.9") {
			t.Errorf("events: %v", evs)
		}
		init := col.find("/_s/v1/init")
		if len(init) != 1 || init[0].Header.Get("X-Reguard-Visitor") != "-."+b64url(mac(testSecret, "visitor-header:-"))[:16] || strings.Contains(fmt.Sprint(init[0].Header), "203.0.113.9") {
			t.Errorf("init headers: %v", init)
		}
	})
	t.Run("behavior and requests off", func(t *testing.T) {
		col := newTestCollector(t)
		base, rg := app(t, col, Options{FlushInterval: time.Hour, Collect: Collect{NoBehavior: true, NoRequests: true}}, shopApp)
		if r := get(t, base, nil); !strings.Contains(r.body, ` data-behavior="off"`) {
			t.Errorf("tag: %q", r.body)
		}
		get(t, base+"/api/x", session)
		_ = rg.Flush(context.Background())
		if n := len(col.find("/_s/v1/server")); n != 0 {
			t.Errorf("%d batches sent", n)
		}
	})
	t.Run("skip", func(t *testing.T) {
		col := newTestCollector(t)
		base, rg := app(t, col, Options{FlushInterval: time.Hour, Collect: Collect{Skip: []string{"/account/*", "/billing"}}, Block: &Block{}}, shopApp)
		if r := get(t, base+"/shop", nil); !strings.Contains(r.body, `data-skip="/account/*,/billing"`) {
			t.Errorf("tag: %q", r.body)
		}
		for _, p := range []string{"/account", "/account/settings", "/billing"} {
			if r := get(t, base+p, session); strings.Contains(r.body, "/_s/sdk.js") {
				t.Errorf("%s tagged", p)
			}
		}
		if r := get(t, base+"/billing/history", nil); !strings.Contains(r.body, "/_s/sdk.js") {
			t.Error(`"/billing" is exact`)
		}
		if r := get(t, base+"/account/settings", map[string]string{"cookie": flaggedCookie(t)}); r.status != 403 {
			t.Errorf("blocking on a skipped page: %d", r.status)
		}
		_ = rg.Flush(context.Background())
		var urls []string
		for _, e := range allEvents(t, col) {
			urls = append(urls, e["url"].(string))
		}
		if strings.Join(urls, ",") != "/shop,/billing/history" {
			t.Errorf("summarized: %v", urls)
		}
	})
}

func TestWithoutAKey(t *testing.T) {
	t.Setenv("REGUARD_KEY", "")
	a, b := mustNew(t, Options{}), mustNew(t, Options{})
	if a.Site() != "" || b.Site() != "" {
		t.Fatal("no key, no site")
	}
	srv := httptest.NewServer(a.Handler(b.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("app " + r.URL.Path))
	}))))
	defer srv.Close()
	if r := get(t, srv.URL+"/_s/sdk.js", nil); r.body != "app /_s/sdk.js" {
		t.Errorf("passthrough: %q", r.body)
	}
	if a.Close(context.Background()) != nil || a.Flush(context.Background()) != nil {
		t.Error("close/flush without a key")
	}
	t.Setenv("REGUARD_KEY", testKey)
	rg := mustNew(t, Options{Collect: Collect{NoRequests: true}})
	if rg.Site() != "shop" {
		t.Errorf("REGUARD_KEY: %q", rg.Site())
	}
	if mustNew(t, Options{Key: "bare_secret"}).Site() != "" {
		t.Error("a key without a site passes through")
	}
}

func TestPace(t *testing.T) {
	paceApp := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/missing"):
			w.WriteHeader(404)
			_, _ = w.Write([]byte("not found"))
		case strings.HasPrefix(r.URL.Path, "/api/"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><head></head><body>page</body></html>"))
		}
	}
	public := map[string]string{"x-forwarded-for": "203.0.113.50"}
	t.Run("documents", func(t *testing.T) {
		col := newTestCollector(t)
		base, _ := app(t, col, Options{Block: &Block{Pace: &Pace{Documents: PaceRate{Burst: 3, PerSecond: 0.001}}}, FlushInterval: time.Hour}, paceApp)
		var statuses []int
		for i := 0; i < 5; i++ {
			statuses = append(statuses, get(t, fmt.Sprintf("%s/docs/page-%d", base, i), public).status)
		}
		if fmt.Sprint(statuses) != "[200 200 200 429 429]" {
			t.Fatalf("statuses: %v", statuses)
		}
		r := get(t, base+"/docs/page-9", public)
		if r.header.Get("Retry-After") != "2" || !strings.Contains(r.body, "Too many requests") || r.header.Get("Content-Type") != "application/json" || !strings.Contains(r.body, `"code":"reguard.pace"`) {
			t.Errorf("paced answer: %v %q", r.header, r.body)
		}
		for i := 0; i < 6; i++ {
			if r := get(t, fmt.Sprintf("%s/docs/b-%d", base, i), with(browser, "x-forwarded-for", "203.0.113.50")); r.status != 200 {
				t.Errorf("browser paced: %d", r.status)
			}
			if r := get(t, fmt.Sprintf("%s/docs/g-%d", base, i), map[string]string{"user-agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "x-forwarded-for": "203.0.113.50"}); r.status != 200 {
				t.Errorf("googlebot paced: %d", r.status)
			}
			if r := get(t, fmt.Sprintf("%s/docs/i-%d", base, i), nil); r.status != 200 {
				t.Errorf("an internal request paced: %d", r.status)
			}
		}
		if r := get(t, base+"/docs/s", map[string]string{"sec-fetch-dest": "document", "x-forwarded-for": "203.0.113.50"}); r.status != 429 {
			t.Errorf("one added header doesn't make a browser: %d", r.status)
		}
		// Reguard hears about it at once, without waiting for the (here: hour-long) tick.
		until(func() bool {
			for _, s := range col.find("/_s/v1/server") {
				if strings.Contains(s.Body, `"pace":"document"`) {
					return true
				}
			}
			return false
		})
		var paced map[string]any
		for _, e := range allEvents(t, col) {
			if e["pace"] != nil {
				paced = e
				break
			}
		}
		if paced == nil || paced["pace"] != "document" || paced["status"] != 429.0 || paced["visitor"] == nil || fmt.Sprint(paced["decision"]) != "map[dryRun:false reason:pace]" {
			t.Errorf("paced event: %v", paced)
		}
	})
	t.Run("not found", func(t *testing.T) {
		col := newTestCollector(t)
		base, _ := app(t, col, Options{Block: &Block{Pace: &Pace{NotFound: PaceRate{Burst: 2, PerSecond: 0.001}}}}, paceApp)
		nav := with(browser, "x-forwarded-for", "203.0.113.50")
		for i := 0; i < 4; i++ {
			if r := get(t, fmt.Sprintf("%s/missing/b-%d", base, i), nav); r.status != 404 {
				t.Errorf("browser miss: %d", r.status)
			}
		}
		if r := get(t, base+"/docs/ok", nav); r.status != 200 {
			t.Errorf("browser: %d", r.status)
		}
		for _, p := range []string{"a", "b", "c"} {
			if r := get(t, base+"/missing/"+p, public); r.status != 404 {
				t.Errorf("miss %s: %d", p, r.status)
			}
		}
		time.Sleep(20 * time.Millisecond)
		if r := get(t, base+"/docs/ok", public); r.status != 429 {
			t.Errorf("cooling down: %d", r.status)
		}
		if r := get(t, base+"/docs/ok", nav); r.status != 200 {
			t.Errorf("a browser at the same address: %d", r.status)
		}
	})
	t.Run("api per page session", func(t *testing.T) {
		col := newTestCollector(t)
		base, _ := app(t, col, Options{Block: &Block{Require: []string{"/api/*"}, Pace: &Pace{API: PaceRate{Burst: 3, PerSecond: 0.001}}}}, paceApp)
		fresh := freshCookie(t, sidA)
		var statuses []int
		for i := 0; i < 5; i++ {
			statuses = append(statuses, get(t, fmt.Sprintf("%s/api/items/%d", base, i), map[string]string{"cookie": fresh, "sec-fetch-dest": "empty", "x-forwarded-for": "203.0.113.50"}).status)
		}
		if fmt.Sprint(statuses) != "[200 200 200 429 429]" {
			t.Errorf("statuses: %v", statuses)
		}
		if r := get(t, base+"/api/items/1", map[string]string{"cookie": freshCookie(t, strings.Repeat("d", 24)), "sec-fetch-dest": "empty", "x-forwarded-for": "203.0.113.50"}); r.status != 200 {
			t.Errorf("another page session: %d", r.status)
		}
		if r := get(t, base+"/docs/x", with(browser, "x-forwarded-for", "203.0.113.50")); r.status != 200 {
			t.Errorf("pages aren't API calls: %d", r.status)
		}
	})
	t.Run("off, and generous by default", func(t *testing.T) {
		col := newTestCollector(t)
		off, _ := app(t, col, Options{Block: &Block{NoPace: true}}, paceApp)
		for i := 0; i < 40; i++ {
			if r := get(t, fmt.Sprintf("%s/docs/p-%d", off, i), public); r.status != 200 {
				t.Fatalf("NoPace: %d", r.status)
			}
		}
		base, _ := app(t, col, Options{Block: &Block{Require: []string{"/api/*"}}}, paceApp)
		fresh := freshCookie(t, sidA)
		var wg sync.WaitGroup
		var mu sync.Mutex
		bad := 0
		for i := 0; i < 30; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				if r := get(t, fmt.Sprintf("%s/api/w/%d", base, i), map[string]string{"cookie": fresh, "sec-fetch-dest": "empty", "x-forwarded-for": "203.0.113.50"}); r.status != 200 {
					mu.Lock()
					bad++
					mu.Unlock()
				}
			}(i)
		}
		wg.Wait()
		if bad != 0 {
			t.Errorf("%d of an SPA's 30 calls on load were refused", bad)
		}
	})
}

func TestSourceMaps(t *testing.T) {
	mapsApp := func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".map") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":3,"sourcesContent":["secret"]}`))
			return
		}
		w.Header().Set("Content-Type", "text/javascript")
		w.Header().Set("SourceMap", "/static/app.js.map")
		w.Header()["X-SourceMap"] = []string{"/static/app.js.map"} // set the way some code does
		w.WriteHeader(200)
		_, _ = w.Write([]byte("void 0;"))
	}
	col := newTestCollector(t)
	base, _ := app(t, col, Options{Block: &Block{}, FlushInterval: 20 * time.Millisecond}, mapsApp)
	if r := get(t, base+"/static/app.js.map", nil); r.status != 404 || r.body != "" {
		t.Errorf("map: %d %q", r.status, r.body)
	}
	if r := get(t, base+"/static/APP.JS.MAP", nil); r.status != 404 {
		t.Errorf("upper-case map: %d", r.status)
	}
	r := get(t, base+"/static/app.js", nil)
	if r.status != 200 || r.header.Get("SourceMap") != "" || r.header.Get("X-SourceMap") != "" || len(r.header.Values("X-SourceMap")) != 0 {
		t.Errorf("js: %d %v", r.status, r.header)
	}
	until(func() bool { return len(col.find("/_s/v1/server")) > 0 })
	if posts := col.find("/_s/v1/server"); len(posts) == 0 || !strings.Contains(posts[0].Body, `"status":404`) {
		t.Errorf("the map request should still be reported: %v", posts)
	}
	plain, _ := app(t, col, Options{}, mapsApp)
	if r := get(t, plain+"/static/app.js.map", nil); r.status != 200 {
		t.Errorf("without block: %d", r.status)
	}
	if r := get(t, plain+"/static/app.js", nil); r.header.Get("SourceMap") != "/static/app.js.map" {
		t.Errorf("without block the header stays: %v", r.header)
	}
	allowed, _ := app(t, col, Options{Block: &Block{}, SourceMaps: "allow"}, mapsApp)
	if r := get(t, allowed+"/static/app.js.map", nil); r.status != 200 {
		t.Errorf("allow: %d", r.status)
	}
}

func TestFreshTagAndBackoff(t *testing.T) {
	col := newTestCollector(t)
	base, _ := app(t, col, Options{Block: &Block{Require: []string{"/api/*"}}}, htmlPage(page))
	if r := get(t, base, map[string]string{"accept": "text/html"}); !strings.Contains(r.body, `data-site="shop" data-fresh="30"`) {
		t.Errorf("fresh: %q", r.body)
	}
	plain, _ := app(t, col, Options{Block: &Block{}}, htmlPage(page))
	if r := get(t, plain, map[string]string{"accept": "text/html"}); !strings.Contains(r.body, testTag) {
		t.Errorf("plain: %q", r.body)
	}

	refusing := newTestCollector(t)
	refusing.serverReply = map[string]string{"error": "monthly usage limit reached"}
	refusing.serverCode = 429
	var errs []error
	var mu sync.Mutex
	base, rg := app(t, refusing, Options{FlushInterval: 20 * time.Millisecond, OnError: func(e error) { mu.Lock(); errs = append(errs, e); mu.Unlock() }}, htmlPage(page))
	get(t, base+"/docs/a", map[string]string{"cookie": "_s=" + sidA})
	until(func() bool { return len(refusing.find("/_s/v1/server")) > 0 })
	for i := 0; i < 5; i++ {
		get(t, fmt.Sprintf("%s/docs/b-%d", base, i), map[string]string{"cookie": "_s=" + sidA})
	}
	time.Sleep(60 * time.Millisecond)
	_ = rg.Flush(context.Background())
	if n := len(refusing.find("/_s/v1/server")); n != 1 {
		t.Errorf("%d batches sent while refused", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(errs) == 0 || !strings.Contains(errs[0].Error(), "429") {
		t.Errorf("errors: %v", errs)
	}
}

func TestFlusherAndHijacker(t *testing.T) {
	col := newTestCollector(t)
	base, rg := app(t, col, Options{FlushInterval: time.Hour}, func(w http.ResponseWriter, r *http.Request) {
		if _, ok := w.(http.Flusher); !ok {
			t.Error("not a Flusher")
		}
		if r.URL.Path == "/ws" {
			conn, buf, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Errorf("hijack: %v", err)
				return
			}
			defer conn.Close()
			_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 8\r\nConnection: close\r\n\r\nhijacked")
			_ = buf.Flush()
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: 1\n\n"))
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Errorf("flush: %v", err)
		}
	})
	if r := get(t, base+"/ws", map[string]string{"cookie": "_s=" + sidA}); r.status != 200 || r.body != "hijacked" {
		t.Errorf("hijacked: %d %q", r.status, r.body)
	}
	if r := get(t, base+"/events", map[string]string{"cookie": "_s=" + sidA}); r.body != "data: 1\n\n" {
		t.Errorf("stream: %q", r.body)
	}
	_ = rg.Flush(context.Background())
	for _, e := range allEvents(t, col) {
		if e["url"] == "/ws" {
			t.Error("a hijacked connection was summarized")
		}
	}
}

func TestStreamingPageFlushesAfterHead(t *testing.T) {
	col := newTestCollector(t)
	release := make(chan struct{})
	base, _ := app(t, col, Options{Collect: Collect{NoRequests: true}}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><head><title>s</title></head><body>shell"))
		w.(http.Flusher).Flush()
		<-release
		_, _ = w.Write([]byte("rest</body></html>"))
	})
	res, err := plainClient.Get(base)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	br := bufio.NewReader(res.Body)
	first := make([]byte, len("<html><head>"+testTag))
	if _, err := io.ReadFull(br, first); err != nil || string(first) != "<html><head>"+testTag {
		t.Fatalf("the shell should arrive before the handler finishes: %q %v", first, err)
	}
	close(release)
	rest, _ := io.ReadAll(br)
	if string(rest) != "<title>s</title></head><body>shellrest</body></html>" {
		t.Errorf("rest: %q", rest)
	}
}

func TestNoPanicsIntoTheApp(t *testing.T) {
	col := newTestCollector(t)
	logs := &logSink{}
	served := 0
	var mu sync.Mutex
	base, _ := app(t, col, Options{
		Block:    &Block{Require: []string{"/api/*"}},
		IgnoreIf: func(r *http.Request) bool { panic("broken ignore") },
		Logger:   logs.logger(slog.LevelDebug),
	}, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		served++
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	})
	if r := get(t, base+"/x", map[string]string{"cookie": "_sv=%%%; _s=; ===; ;", "referer": "::not a url", "x-forwarded-for": ", ,"}); r.status != 200 || r.body != "ok" {
		t.Errorf("served untouched: %d %q", r.status, r.body)
	}
	mu.Lock()
	defer mu.Unlock()
	if served != 1 || !strings.Contains(logs.String(), "IgnoreIf panicked (broken ignore): treated as false") {
		t.Errorf("served %d, log %q", served, logs.String())
	}
	for _, tok := range []string{"", "v1", "v1..", "v1.a.b.c", "v2.a.b", "v1.!!!.???"} {
		if verifyVerdict(testSecret, tok, "shop", "", false, time.Now().UnixMilli()) != nil {
			t.Errorf("token %q verified", tok)
		}
	}
}
