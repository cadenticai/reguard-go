package reguard

// Conformance with the Node SDK: vectors.json holds what the Node implementation answers for a fixed
// set of inputs (generated from the Node SDK). Every section must match.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type vectorFile struct {
	Site   string `json:"site"`
	Secret string `json:"secret"`
	Key    string `json:"key"`
	Now    int64  `json:"now"`

	ParseSiteKey []struct {
		Input string `json:"input"`
		Out   *struct {
			Site    string `json:"site"`
			Version int    `json:"version"`
			Secret  string `json:"secret"`
		} `json:"out"`
	} `json:"parseSiteKey"`
	CookieValue []struct {
		Header *string `json:"header"`
		Name   string  `json:"name"`
		Out    *string `json:"out"`
	} `json:"cookieValue"`
	Verdicts []struct {
		Why   string   `json:"why"`
		Token string   `json:"token"`
		Site  string   `json:"site"`
		Sid   *string  `json:"sid"`
		Out   *Verdict `json:"out"`
	} `json:"verdicts"`
	ResolveCollect []struct {
		Input    any `json:"input"`
		Out      any `json:"out"`
		Warnings int `json:"warnings"`
	} `json:"resolveCollect"`
	SkipMatcher []struct {
		Patterns []string `json:"patterns"`
		Path     string   `json:"path"`
		Out      bool     `json:"out"`
	} `json:"skipMatcher"`
	CollectAttributes []struct {
		Settings collectSettings   `json:"settings"`
		Out      map[string]string `json:"out"`
	} `json:"collectAttributes"`
	NormalizeEndpoint []struct{ Input, Out string } `json:"normalizeEndpoint"`
	PrivateURL        []struct{ Input, Out string } `json:"privateUrl"`
	Values            []struct {
		Value    string  `json:"value"`
		Shape    string  `json:"shape"`
		Strong   bool    `json:"strong"`
		Boundary *string `json:"boundary"`
	} `json:"values"`
	DescribeExchange []struct {
		Input struct {
			Method              string `json:"method"`
			URL                 string `json:"url"`
			RequestContentType  string `json:"requestContentType"`
			RequestBody         string `json:"requestBody"`
			RequestBytes        int64  `json:"requestBytes"`
			Status              int    `json:"status"`
			ResponseContentType string `json:"responseContentType"`
			ResponseBytes       int64  `json:"responseBytes"`
		} `json:"input"`
		Out any `json:"out"`
	} `json:"describeExchange"`
	IsAPILike []struct {
		URL          string `json:"url"`
		ContentType  string `json:"contentType"`
		RequestBytes int64  `json:"requestBytes"`
		Out          bool   `json:"out"`
	} `json:"isApiLike"`
	IsSpeculative []struct {
		Headers map[string]string `json:"headers"`
		Out     bool              `json:"out"`
	} `json:"isSpeculative"`
	ToolOf []struct {
		UA  string     `json:"ua"`
		Out *toolMatch `json:"out"`
	} `json:"toolOf"`
	BrowserIncoherence []struct {
		Input browserVector `json:"input"`
		Out   []string      `json:"out"`
	} `json:"browserIncoherence"`
	Watchworthy []struct {
		Input struct {
			browserVector
			Path   string       `json:"path"`
			Status int          `json:"status"`
			Traits *pathTraitsT `json:"traits"`
		} `json:"input"`
		Out bool `json:"out"`
	} `json:"watchworthy"`
	Paths []struct {
		URL    string `json:"url"`
		RSC    bool   `json:"rsc"`
		Kind   string `json:"kind"`
		Traits any    `json:"traits"`
	} `json:"paths"`
	Allowance struct {
		Capacity  float64 `json:"capacity"`
		PerSecond float64 `json:"perSecond"`
		Steps     []struct {
			Key string  `json:"key"`
			At  float64 `json:"at"`
			Out bool    `json:"out"`
		} `json:"steps"`
	} `json:"allowance"`
	HMAC struct {
		Hash16      []struct{ Input, Out string } `json:"hash16"`
		VisitorHash []struct {
			Address string `json:"address"`
			Out     string `json:"out"`
		} `json:"visitorHash"`
	} `json:"hmac"`
	Middleware struct {
		ScriptTags []struct {
			Options map[string]any `json:"options"`
			Tag     string         `json:"tag"`
		} `json:"scriptTags"`
		Inject []struct {
			Why           string   `json:"why"`
			ContentType   string   `json:"contentType"`
			Chunks        []string `json:"chunks"`
			Status        int      `json:"status"`
			Out           string   `json:"out"`
			ContentLength *string  `json:"contentLength"`
		} `json:"inject"`
		Proxy struct {
			Request struct {
				Method  string            `json:"method"`
				Path    string            `json:"path"`
				Headers map[string]string `json:"headers"`
			} `json:"request"`
			UpstreamURL     string            `json:"upstreamUrl"`
			UpstreamHeaders map[string]string `json:"upstreamHeaders"`
			Response        struct {
				Status  int            `json:"status"`
				Headers map[string]any `json:"headers"`
				Body    string         `json:"body"`
			} `json:"response"`
		} `json:"proxy"`
		ProxyAddressesOff struct {
			UpstreamHeaders map[string]string `json:"upstreamHeaders"`
		} `json:"proxyAddressesOff"`
		Summaries struct {
			Requests []summaryRequest `json:"requests"`
			Masked   summaryVector    `json:"masked"`
			Hashed   summaryVector    `json:"hashed"`
			Off      summaryVector    `json:"off"`
		} `json:"summaries"`
	} `json:"middleware"`
}

type browserVector struct {
	UserAgent      string `json:"userAgent"`
	AcceptLanguage string `json:"acceptLanguage"`
	Accept         string `json:"accept"`
	SecFetchMode   string `json:"secFetchMode"`
	SecChUa        string `json:"secChUa"`
	Secure         *bool  `json:"secure"`
}

func (b browserVector) headers() browserHeaders {
	return browserHeaders{UserAgent: b.UserAgent, AcceptLanguage: b.AcceptLanguage, Accept: b.Accept, SecFetchMode: b.SecFetchMode, SecChUa: b.SecChUa, Secure: b.Secure}
}

type summaryRequest struct {
	Method      string            `json:"method"`
	Path        string            `json:"path"`
	Headers     map[string]string `json:"headers"`
	Status      int               `json:"status"`
	ContentType string            `json:"contentType"`
	Body        string            `json:"body"`
}

type summaryVector struct {
	URL           string `json:"url"`
	Authorization string `json:"authorization"`
	Batch         *struct {
		Site    string           `json:"site"`
		Collect any              `json:"collect"`
		Events  []map[string]any `json:"events"`
	} `json:"batch"`
}

var (
	vectorsOnce sync.Once
	vectorsData *vectorFile
	vectorsErr  error
)

func loadVectors(t *testing.T) *vectorFile {
	t.Helper()
	vectorsOnce.Do(func() {
		// A standalone copy of this module carries the vectors in testdata/; the monorepo keeps
		// the source of truth beside the other SDKs.
		raw, err := os.ReadFile("testdata/vectors.json")
		if errors.Is(err, fs.ErrNotExist) {
			raw, err = os.ReadFile("../conformance/vectors.json")
		}
		if err != nil {
			vectorsErr = err
			return
		}
		vectorsData = &vectorFile{}
		vectorsErr = json.Unmarshal(raw, vectorsData)
	})
	if vectorsErr != nil {
		t.Fatalf("vectors: %v (they are generated from the Node SDK)", vectorsErr)
	}
	return vectorsData
}

// normalized round-trips a value through JSON, for comparing with decoded vectors.
func normalized(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func jsonOf(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestConformancePure(t *testing.T) {
	v := loadVectors(t)
	hash16 := func(s string) string { return b64url(mac(v.Secret, s))[:16] }

	t.Run("parseSiteKey", func(t *testing.T) {
		for _, c := range v.ParseSiteKey {
			got := parseSiteKey(c.Input)
			switch {
			case c.Out == nil && got != nil:
				t.Errorf("%q: got %+v, want nil", c.Input, got)
			case c.Out != nil && (got == nil || got.Site != c.Out.Site || got.Version != c.Out.Version || got.Secret != c.Out.Secret):
				t.Errorf("%q: got %+v, want %+v", c.Input, got, c.Out)
			}
		}
	})
	t.Run("cookieValue", func(t *testing.T) {
		for _, c := range v.CookieValue {
			h := ""
			if c.Header != nil {
				h = *c.Header
			}
			got, ok := cookieValue(h, c.Name)
			if (c.Out == nil) == ok || (c.Out != nil && got != *c.Out) {
				t.Errorf("%v %q: got %q/%v, want %v", c.Header, c.Name, got, ok, c.Out)
			}
		}
	})
	t.Run("verdicts", func(t *testing.T) {
		for _, c := range v.Verdicts {
			sid := ""
			if c.Sid != nil {
				sid = *c.Sid
			}
			got := verifyVerdict(v.Secret, c.Token, c.Site, sid, c.Sid != nil, v.Now)
			if c.Out == nil {
				if got != nil {
					t.Errorf("%s: got %+v, want nil", c.Why, got)
				}
				continue
			}
			if got == nil || !reflect.DeepEqual(normalized(t, got), normalized(t, c.Out)) {
				t.Errorf("%s: got %s, want %s", c.Why, jsonOf(got), jsonOf(c.Out))
			}
		}
	})
	t.Run("resolveCollect", func(t *testing.T) {
		for _, c := range v.ResolveCollect {
			input := c.Input
			if s, ok := input.(string); ok && s == "__undefined__" {
				input = nil
			}
			warnings := 0
			got := resolveCollectValue(input, func(string) { warnings++ })
			if !reflect.DeepEqual(normalized(t, got), c.Out) || warnings != c.Warnings {
				t.Errorf("%s: got %s (%d warnings), want %s (%d)", jsonOf(c.Input), jsonOf(got), warnings, jsonOf(c.Out), c.Warnings)
			}
		}
	})
	t.Run("skipMatcher", func(t *testing.T) {
		for _, c := range v.SkipMatcher {
			if got := skipMatcher(c.Patterns)(c.Path); got != c.Out {
				t.Errorf("%v %q: got %v", c.Patterns, c.Path, got)
			}
		}
	})
	t.Run("collectAttributes", func(t *testing.T) {
		for _, c := range v.CollectAttributes {
			got := map[string]string{}
			for _, a := range collectAttributes(c.Settings) {
				got[a.name] = a.value
			}
			if !reflect.DeepEqual(got, c.Out) && !(len(got) == 0 && len(c.Out) == 0) {
				t.Errorf("%+v: got %v, want %v", c.Settings, got, c.Out)
			}
		}
	})
	t.Run("normalizeEndpoint", func(t *testing.T) {
		for _, c := range v.NormalizeEndpoint {
			if got := normalizeEndpoint(c.Input); got != c.Out {
				t.Errorf("%q: got %q, want %q", c.Input, got, c.Out)
			}
		}
	})
	t.Run("privateUrl", func(t *testing.T) {
		for _, c := range v.PrivateURL {
			if got := privateUrl(c.Input); got != c.Out {
				t.Errorf("%q: got %q, want %q", c.Input, got, c.Out)
			}
		}
	})
	t.Run("values", func(t *testing.T) {
		for _, c := range v.Values {
			want := ""
			if c.Boundary != nil {
				want = *c.Boundary
			}
			if s, st, b := shapeOf(c.Value), strongMarker(c.Value), boundaryOf(c.Value); s != c.Shape || st != c.Strong || b != want {
				t.Errorf("%q: got %s/%v/%q, want %s/%v/%q", c.Value, s, st, b, c.Shape, c.Strong, want)
			}
		}
	})
	t.Run("describeExchange", func(t *testing.T) {
		for _, c := range v.DescribeExchange {
			in := c.Input
			got := describeExchange(hash16, exchangeInput{Method: in.Method, URL: in.URL, RequestContentType: in.RequestContentType, RequestBody: in.RequestBody, RequestBytes: in.RequestBytes, Status: in.Status, ResponseContentType: in.ResponseContentType, ResponseBytes: in.ResponseBytes})
			if !reflect.DeepEqual(normalized(t, got), c.Out) {
				t.Errorf("%s %s:\n got %s\nwant %s", in.Method, in.URL, jsonOf(got), jsonOf(c.Out))
			}
		}
	})
	t.Run("isApiLike", func(t *testing.T) {
		for _, c := range v.IsAPILike {
			if got := isApiLike(c.URL, c.ContentType, c.RequestBytes); got != c.Out {
				t.Errorf("%+v: got %v", c, got)
			}
		}
	})
	t.Run("isSpeculative", func(t *testing.T) {
		for _, c := range v.IsSpeculative {
			get := func(n string) (string, bool) { s, ok := c.Headers[n]; return s, ok }
			if got := isSpeculative(get); got != c.Out {
				t.Errorf("%v: got %v", c.Headers, got)
			}
		}
	})
	t.Run("toolOf", func(t *testing.T) {
		for _, c := range v.ToolOf {
			got := toolOf(c.UA)
			if (got == nil) != (c.Out == nil) || (got != nil && *got != *c.Out) {
				t.Errorf("%q: got %+v, want %+v", c.UA, got, c.Out)
			}
		}
	})
	t.Run("browserIncoherence", func(t *testing.T) {
		for _, c := range v.BrowserIncoherence {
			got := browserIncoherence(c.Input.headers())
			if !reflect.DeepEqual(got, c.Out) && !(len(got) == 0 && len(c.Out) == 0) {
				t.Errorf("%+v: got %v, want %v", c.Input, got, c.Out)
			}
		}
	})
	t.Run("watchworthy", func(t *testing.T) {
		for _, c := range v.Watchworthy {
			in := watchInput{browserHeaders: c.Input.headers(), Path: c.Input.Path, Status: c.Input.Status, Traits: c.Input.Traits}
			if got := watchworthy(in); got != c.Out {
				t.Errorf("%+v: got %v", c.Input, got)
			}
		}
	})
	t.Run("paths", func(t *testing.T) {
		for _, c := range v.Paths {
			kind, traits := requestKind(c.URL, c.RSC), pathTraits(c.URL, c.RSC)
			if kind != c.Kind || !reflect.DeepEqual(normalized(t, traits), c.Traits) {
				t.Errorf("%q rsc=%v: got %s %s, want %s %s", c.URL, c.RSC, kind, jsonOf(traits), c.Kind, jsonOf(c.Traits))
			}
		}
	})
	t.Run("allowance", func(t *testing.T) {
		a := newAllowance(v.Allowance.Capacity, v.Allowance.PerSecond/1000, 50_000)
		for i, s := range v.Allowance.Steps {
			if got := a.take(s.Key, s.At); got != s.Out {
				t.Errorf("step %d (%s at %v): got %v", i, s.Key, s.At, got)
			}
		}
	})
	t.Run("hmac", func(t *testing.T) {
		for _, c := range v.HMAC.Hash16 {
			if got := hash16(c.Input); got != c.Out {
				t.Errorf("hash16 %q: got %q", c.Input, got)
			}
		}
		for _, c := range v.HMAC.VisitorHash {
			if got := visitorHash(v.Secret, c.Address); got != c.Out {
				t.Errorf("visitorHash %q: got %q", c.Address, got)
			}
		}
	})
}

// optionsFrom maps the Node options used by the vectors onto Options.
func optionsFrom(t *testing.T, o map[string]any) Options {
	t.Helper()
	var opts Options
	if c, ok := o["collect"].(map[string]any); ok {
		if s, ok := c["pages"].(string); ok {
			opts.Collect.Pages = s
		}
		if s, ok := c["addresses"].(string); ok {
			opts.Collect.Addresses = s
		}
		if b, ok := c["behavior"].(bool); ok && !b {
			opts.Collect.NoBehavior = true
		}
		if list, ok := c["skip"].([]any); ok {
			for _, s := range list {
				opts.Collect.Skip = append(opts.Collect.Skip, s.(string))
			}
		}
	}
	if b, ok := o["block"].(map[string]any); ok {
		opts.Block = &Block{}
		if list, ok := b["require"].([]any); ok {
			for _, s := range list {
				opts.Block.Require = append(opts.Block.Require, s.(string))
			}
		}
		if ms, ok := b["requireMaxAgeMs"].(float64); ok {
			opts.Block.RequireMaxAge = time.Duration(ms) * time.Millisecond
		}
	}
	return opts
}

// fakeCollector answers like the vectors' stand-in: summaries get {"ok":true}; anything else gets
// "collector says hi" with a session cookie.
type fakeCollector struct {
	*httptest.Server
	mu   sync.Mutex
	seen []seenRequest
}

type seenRequest struct {
	Method string
	URL    string
	Header http.Header
	Body   string
}

func newFakeCollector(t *testing.T) *fakeCollector {
	f := &fakeCollector{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.seen = append(f.seen, seenRequest{Method: r.Method, URL: r.URL.RequestURI(), Header: r.Header.Clone(), Body: string(body)})
		f.mu.Unlock()
		if r.URL.Path == "/_s/v1/server" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Set-Cookie", "_s=newsid; Path=/; HttpOnly")
		w.Header().Set("X-Collector", "1")
		w.Header().Set("Content-Length", "17")
		_, _ = w.Write([]byte("collector says hi"))
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeCollector) requests(path string) []seenRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []seenRequest
	for _, s := range f.seen {
		if strings.HasPrefix(s.URL, path) {
			out = append(out, s)
		}
	}
	return out
}

func lowerHeaders(h http.Header, drop ...string) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		out[strings.ToLower(k)] = strings.Join(v, ", ")
	}
	for _, d := range drop {
		delete(out, d)
	}
	return out
}

// send makes one request with exactly these headers ("host" sets the Host).
func send(t *testing.T, client *http.Client, base, method, path string, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		if strings.EqualFold(k, "host") {
			req.Host = v
			continue
		}
		req.Header[http.CanonicalHeaderKey(k)] = []string{v}
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

var plainClient = &http.Client{
	Transport:     &http.Transport{DisableCompression: true},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func TestConformanceMiddleware(t *testing.T) {
	v := loadVectors(t)
	m := v.Middleware

	t.Run("scriptTags", func(t *testing.T) {
		for _, c := range m.ScriptTags {
			opts := optionsFrom(t, c.Options)
			opts.Key, opts.Collector, opts.NoForward = v.Key, "http://127.0.0.1:9", true
			rg := New(opts)
			if string(rg.tag) != c.Tag {
				t.Errorf("%v:\n got %s\nwant %s", c.Options, rg.tag, c.Tag)
			}
			srv := httptest.NewServer(rg.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte("<html><head></head><body></body></html>"))
			})))
			res := send(t, plainClient, srv.URL, "GET", "/", map[string]string{"accept": "text/html"})
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()
			srv.Close()
			if want := "<html><head>" + c.Tag + "</head><body></body></html>"; string(body) != want {
				t.Errorf("%v served:\n got %s\nwant %s", c.Options, body, want)
			}
		}
	})

	t.Run("inject", func(t *testing.T) {
		rg := New(Options{Key: v.Key, Collector: "http://127.0.0.1:9", NoForward: true})
		for _, c := range m.Inject {
			c := c
			srv := httptest.NewServer(rg.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", c.ContentType)
				w.WriteHeader(c.Status)
				for _, chunk := range c.Chunks {
					_, _ = w.Write([]byte(chunk))
				}
			})))
			res := send(t, plainClient, srv.URL, "GET", "/page", map[string]string{"accept": "text/html"})
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()
			srv.Close()
			if string(body) != c.Out || res.StatusCode != c.Status {
				t.Errorf("%s:\n got %d %s\nwant %d %s", c.Why, res.StatusCode, body, c.Status, c.Out)
			}
			// Node streams a rewritten page without Content-Length; net/http computes a correct one for
			// short bodies. Either way, never a stale one.
			cl := res.Header.Get("Content-Length")
			if c.ContentLength != nil && cl != *c.ContentLength {
				t.Errorf("%s: content-length %q, want %q", c.Why, cl, *c.ContentLength)
			}
			if c.ContentLength == nil && cl != "" && cl != itoa(len(body)) {
				t.Errorf("%s: content-length %q for a %d-byte body", c.Why, cl, len(body))
			}
		}
	})

	t.Run("proxy", func(t *testing.T) {
		for _, tc := range []struct {
			collect Collect
			want    map[string]string
		}{{Collect{}, m.Proxy.UpstreamHeaders}, {Collect{Addresses: "off"}, m.ProxyAddressesOff.UpstreamHeaders}} {
			col := newFakeCollector(t)
			rg := New(Options{Key: v.Key, Collector: col.URL, NoForward: true, Collect: tc.collect})
			srv := httptest.NewServer(rg.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Error("the app never sees /_s/*")
			})))
			res := send(t, plainClient, srv.URL, m.Proxy.Request.Method, m.Proxy.Request.Path, m.Proxy.Request.Headers)
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()
			srv.Close()
			up := col.requests("/_s/sdk.js")
			if len(up) != 1 {
				t.Fatalf("upstream requests: %d", len(up))
			}
			if want := strings.TrimPrefix(m.Proxy.UpstreamURL, "http://collector.test"); up[0].URL != want {
				t.Errorf("upstream url %q, want %q", up[0].URL, want)
			}
			// Accept-Encoding is the HTTP client's own (it decompresses), as in Node's fetch.
			if got := lowerHeaders(up[0].Header, "accept-encoding"); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("upstream headers (%+v):\n got %v\nwant %v", tc.collect, got, tc.want)
			}
			if tc.collect.Addresses == "" {
				want := m.Proxy.Response
				if res.StatusCode != want.Status || string(body) != want.Body {
					t.Errorf("response %d %q, want %d %q", res.StatusCode, body, want.Status, want.Body)
				}
				for _, h := range []string{"content-type", "x-collector"} {
					if got := res.Header.Get(h); got != want.Headers[h] {
						t.Errorf("response %s %q, want %v", h, got, want.Headers[h])
					}
				}
				if got := res.Header.Values("Set-Cookie"); !reflect.DeepEqual(normalized(t, got), want.Headers["set-cookie"]) {
					t.Errorf("set-cookie %v, want %v", got, want.Headers["set-cookie"])
				}
			}
		}
	})

	t.Run("summaries", func(t *testing.T) {
		reqs := m.Summaries.Requests
		for _, tc := range []struct {
			name    string
			collect Collect
			want    summaryVector
		}{
			{"masked", Collect{}, m.Summaries.Masked},
			{"hashed", Collect{Pages: "hashed"}, m.Summaries.Hashed},
			{"off", Collect{Pages: "off", Addresses: "off"}, m.Summaries.Off},
		} {
			col := newFakeCollector(t)
			rg := New(Options{Key: v.Key, Collector: col.URL, Collect: tc.collect, FlushInterval: time.Hour, Ignore: func(p string) bool { return p == "/healthz" }})
			srv := httptest.NewServer(rg.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for _, q := range reqs {
					if pathOf(q.Path) == r.URL.Path {
						w.Header().Set("Content-Type", q.ContentType)
						w.WriteHeader(q.Status)
						_, _ = w.Write([]byte(q.Body))
						return
					}
				}
				w.WriteHeader(500)
			})))
			for _, q := range reqs {
				res := send(t, plainClient, srv.URL, q.Method, q.Path, q.Headers)
				_, _ = io.Copy(io.Discard, res.Body)
				res.Body.Close()
			}
			srv.Close()
			if err := rg.Close(context.Background()); err != nil {
				t.Fatal(err)
			}
			posts := col.requests("/_s/v1/server")
			if len(posts) == 0 || tc.want.Batch == nil {
				t.Fatalf("%s: %d batches sent (vector has batch: %v)", tc.name, len(posts), tc.want.Batch != nil)
			}
			if posts[0].Header.Get("Authorization") != tc.want.Authorization {
				t.Errorf("%s: authorization header differs", tc.name)
			}
			var got struct {
				Site    string           `json:"site"`
				Collect any              `json:"collect"`
				Events  []map[string]any `json:"events"`
			}
			if err := json.Unmarshal([]byte(posts[0].Body), &got); err != nil {
				t.Fatal(err)
			}
			if got.Site != tc.want.Batch.Site || !reflect.DeepEqual(got.Collect, tc.want.Batch.Collect) {
				t.Errorf("%s: batch %s %v, want %s %v", tc.name, got.Site, got.Collect, tc.want.Batch.Site, tc.want.Batch.Collect)
			}
			strip := func(e map[string]any) map[string]any {
				delete(e, "at")
				if c, ok := e["client"].(map[string]any); ok {
					delete(c, "order")
					delete(c, "httpVersion")
				}
				return e
			}
			if len(got.Events) != len(tc.want.Batch.Events) {
				t.Fatalf("%s: %d events, want %d:\n got %s\nwant %s", tc.name, len(got.Events), len(tc.want.Batch.Events), jsonOf(got.Events), jsonOf(tc.want.Batch.Events))
			}
			for i := range got.Events {
				g, w := strip(got.Events[i]), strip(tc.want.Batch.Events[i])
				if !reflect.DeepEqual(g, w) {
					t.Errorf("%s event %d:\n got %s\nwant %s", tc.name, i, jsonOf(g), jsonOf(w))
				}
			}
		}
	})
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
