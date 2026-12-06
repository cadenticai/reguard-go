package reguard

// 0.9, mirroring packages/node/test/v09.test.ts plus what is particular to Go: the visitor on
// verdicts (signed, pushed and merged), the visitors API client and its errors, the middleware's
// Visitor and Events, and webhook verification beyond the conformance vectors.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"reguard.site/reguard/internal/sign"
)

const (
	vidA = "vis_AbCdEfGhIjKlMnOpQrStUv"
	vidB = "vis_BbCdEfGhIjKlMnOpQrStUv"
	vidC = "vis_CbCdEfGhIjKlMnOpQrStUv"
)

func TestVisitorOnVerdicts(t *testing.T) {
	t.Run("signed: read from the verdict, absent from older collectors, ignored unless a visitor id", func(t *testing.T) {
		now := time.Now().UnixMilli()
		read := func(over map[string]any) *Verdict {
			return verifyVerdict(testSecret, signed(t, payload(over)), "shop", sidA, true, now)
		}
		if v := read(map[string]any{"vid": vidA}); v == nil || v.Visitor != vidA {
			t.Errorf("with vid: %+v", v)
		}
		if v := read(nil); v == nil || v.Visitor != "" {
			t.Errorf("without: %+v", v)
		}
		for _, odd := range []any{5, "not-a-visitor", vidA + "x", "VIS_AbCdEfGhIjKlMnOpQrStUv", " " + vidA} {
			if v := read(map[string]any{"vid": odd}); v == nil || v.Visitor != "" {
				t.Errorf("%#v is no visitor, and the verdict still holds: %+v", odd, v)
			}
		}
		// In JSON the field is "visitor", as the docs and the other SDKs have it (the signed payload's
		// "vid" is read by verifyVerdict alone).
		b, _ := json.Marshal(read(map[string]any{"vid": vidA}))
		if !strings.Contains(string(b), `"visitor":"`+vidA+`"`) || strings.Contains(string(b), `"vid"`) {
			t.Errorf("JSON: %s", b)
		}
		if b, _ := json.Marshal(read(nil)); strings.Contains(string(b), `"visitor"`) || strings.Contains(string(b), `"vid"`) {
			t.Errorf("JSON without a visitor: %s", b)
		}
	})

	t.Run("merged: the first valid visitor, the browser's, else the pushed one's", func(t *testing.T) {
		claim := Claim{Rule: "r", Label: LabelReverseEngineering, Stage: StageAlert}
		pushed := pushedVerdict(sidA, "shop", []Claim{claim}, 0, vidB)
		browser := &Verdict{V: 1, Sid: sidA, Site: "shop", Outcome: "insufficient_evidence", Claims: []Claim{}, Visitor: vidA, Source: SourceBrowser}
		if v := mergeVerdicts(browser, pushed); v.Visitor != vidA || v.Source != SourceBoth {
			t.Errorf("both named: %+v", v)
		}
		for _, other := range []string{"", "not-a-visitor"} {
			b := *browser
			b.Visitor = other
			if v := mergeVerdicts(&b, pushed); v.Visitor != vidB {
				t.Errorf("browser %q: %+v", other, v)
			}
			p := *pushed
			p.Visitor = other
			if v := mergeVerdicts(&b, &p); v.Visitor != "" {
				t.Errorf("browser and pushed %q: %+v", other, v)
			}
			if v := mergeVerdicts(nil, &p); v.Visitor != "" {
				t.Errorf("pushed %q only: %+v", other, v)
			}
		}
		if v := mergeVerdicts(nil, pushed); v.Visitor != vidB || v.Source != SourceServer {
			t.Errorf("pushed only: %+v", v)
		}
		if v := mergeVerdicts(browser, nil); v != browser {
			t.Errorf("browser only: %+v", v)
		}
	})

	t.Run("pushed: the session's visitor, else the address's; only ids that look like one", func(t *testing.T) {
		col := newTestCollector(t)
		claim := map[string]string{"rule": "exploration.claim.crawler_plus_enumeration", "label": "automated_exploration", "stage": "alert"}
		address := "203.0.113.41"
		named, unnamed, odd := strings.Repeat("n", 24), strings.Repeat("u", 24), strings.Repeat("o", 24)
		col.answer(200, map[string]any{"flagged": map[string]any{
			"sessions": []any{
				map[string]any{"sid": named, "claims": []any{claim}, "vid": vidA},
				map[string]any{"sid": unnamed, "claims": []any{claim}},
				map[string]any{"sid": odd, "claims": []any{claim}, "vid": vidA + "x"},
			},
			"visitors": []any{map[string]any{"visitor": visitorHash(testSecret, address), "claims": []any{claim}, "vid": vidB}},
		}})
		var mu sync.Mutex
		var last *Verdict
		base, rg := app(t, col, Options{FlushInterval: time.Hour}, func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			last = FromRequest(r)
			mu.Unlock()
		})
		visitorOf := func(headers map[string]string) string {
			t.Helper()
			get(t, base, headers)
			mu.Lock()
			defer mu.Unlock()
			if last == nil {
				t.Fatalf("%v: no verdict", headers)
			}
			return last.Visitor
		}
		get(t, base, map[string]string{"cookie": "_s=" + named})
		if err := rg.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
		public := func(cookie string) map[string]string {
			h := map[string]string{"x-forwarded-for": address}
			if cookie != "" {
				h["cookie"] = cookie
			}
			return h
		}
		for _, c := range []struct {
			why     string
			headers map[string]string
			want    string
		}{
			{"flagged session, flagged address", public("_s=" + named), vidA},
			{"flagged session without a visitor, flagged address", public("_s=" + unnamed), vidB},
			{"flagged address only", public(""), vidB},
			{"flagged session from your own network", map[string]string{"cookie": "_s=" + named}, vidA},
			{"flagged session without a visitor, your own network", map[string]string{"cookie": "_s=" + unnamed}, ""},
			{"a vid that isn't a visitor id", map[string]string{"cookie": "_s=" + odd}, ""},
			{"a browser verdict's visitor comes first", map[string]string{"cookie": "_s=" + named + "; _sv=" + signed(t, payload(map[string]any{"sid": named, "claims": []any{}, "vid": vidC}))}, vidC},
			{"a browser verdict without one takes the pushed visitor", map[string]string{"cookie": "_s=" + named + "; _sv=" + signed(t, payload(map[string]any{"sid": named, "claims": []any{}}))}, vidA},
			{"a browser verdict naming something else takes the pushed visitor", map[string]string{"cookie": "_s=" + named + "; _sv=" + signed(t, payload(map[string]any{"sid": named, "claims": []any{}, "vid": "not-a-visitor"}))}, vidA},
		} {
			if got := visitorOf(c.headers); got != c.want {
				t.Errorf("%s: visitor %q, want %q", c.why, got, c.want)
			}
		}
	})
}

// apiAnswer answers the visitors API like the collector does, recording the calls.
func apiAnswer(status int, body string) *recordingTransport {
	return &recordingTransport{answer: func(*http.Request) (int, string) { return status, body }}
}

func apiClient(t *testing.T, rt http.RoundTripper) *Client {
	t.Helper()
	c, err := NewClient(ClientOptions{Key: testKey, Collector: "https://collector.example", HTTPClient: &http.Client{Transport: rt}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// apiError is err as an *APIError (failing the test when it isn't one).
func apiError(t *testing.T, err error) *APIError {
	t.Helper()
	var e *APIError
	if !errors.As(err, &e) {
		t.Fatalf("not an *APIError: %#v", err)
	}
	return e
}

func TestClientOptions(t *testing.T) {
	t.Setenv("REGUARD_KEY", "")
	t.Setenv("REGUARD_COLLECTOR", "")
	for _, c := range []struct {
		why    string
		opts   ClientOptions
		env    string
		option string
		not    string // never in the message
	}{
		{"not a key", ClientOptions{Key: "nope nope"}, "", "Key", ""},
		{"a key with a bad secret", ClientOptions{Key: "rgk.shop.v1.bad$secret"}, "", "Key", "bad$secret"},
		{"a key from before v0.4", ClientOptions{Key: "bare_secret-123"}, "", "Key", "bare_secret"},
		{"a bad key passed in code, whatever REGUARD_KEY says", ClientOptions{Key: " nope "}, testKey, "Key", ""},
		{"a collector that isn't a URL", ClientOptions{Collector: "ftp://collector.example"}, "", "Collector", ""},
		{"too short a timeout", ClientOptions{Timeout: time.Millisecond}, "", "Timeout", ""},
		{"too long a timeout", ClientOptions{Timeout: time.Hour}, "", "Timeout", ""},
	} {
		t.Setenv("REGUARD_KEY", c.env)
		_, err := NewClient(c.opts)
		var ce *ConfigError
		if !errors.As(err, &ce) || ce.Option != c.option || (ce.Code != CodeInvalidValue && ce.Code != CodeOutOfRange) {
			t.Errorf("%s: %v", c.why, err)
			continue
		}
		if c.not != "" && strings.Contains(err.Error(), c.not) {
			t.Errorf("%s: the message shows the secret: %v", c.why, err)
		}
	}

	t.Run("REGUARD_KEY that isn't a site key: the app starts, calls say so", func(t *testing.T) {
		for _, env := range []string{"nope nope", "bare_secret-123", "rgk.shop.v1.bad$secret"} {
			t.Setenv("REGUARD_KEY", env)
			rt := apiAnswer(200, `{}`)
			c, err := NewClient(ClientOptions{HTTPClient: &http.Client{Transport: rt}})
			if err != nil {
				t.Fatalf("%q: %v", env, err)
			}
			_, err = c.Events(context.Background(), EventsQuery{})
			if e := apiError(t, err); e.Status != 0 || e.Message != "REGUARD_KEY isn't a site key (rgk.<site>.v<n>.…)." || strings.Contains(e.Error(), env) {
				t.Errorf("%q, events: %+v", env, e)
			}
			_, err = c.Visitor(context.Background(), vidA)
			if e := apiError(t, err); e.Status != 0 || !strings.HasPrefix(e.Message, "REGUARD_KEY isn't a site key") {
				t.Errorf("%q, visitor: %+v", env, e)
			}
			if _, err := c.Visitor(context.Background(), "nope"); apiError(t, err).Status != 400 {
				t.Errorf("%q, a bad id is refused first: %v", env, err)
			}
			if n := len(rt.calls()); n != 0 {
				t.Errorf("%q: %d requests", env, n)
			}
			// A key passed in code is used instead.
			ok, err := NewClient(ClientOptions{Key: testKey, HTTPClient: &http.Client{Transport: apiAnswer(200, `{"events":[],"next":null,"hasMore":false}`)}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ok.Events(context.Background(), EventsQuery{}); err != nil {
				t.Errorf("%q with a Key: %v", env, err)
			}
		}
	})

	t.Run("no key: every call fails, without a request", func(t *testing.T) {
		t.Setenv("REGUARD_KEY", "")
		rt := apiAnswer(200, `{}`)
		c, err := NewClient(ClientOptions{Key: "   ", HTTPClient: &http.Client{Transport: rt}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Events(context.Background(), EventsQuery{})
		if e := apiError(t, err); e.Status != 0 || e.Message != "no site key: set Key or REGUARD_KEY" || e.Error() != "reguard: no site key: set Key or REGUARD_KEY" {
			t.Errorf("events: %+v", e)
		}
		_, err = c.Visitor(context.Background(), vidA)
		if e := apiError(t, err); e.Status != 0 {
			t.Errorf("visitor: %+v", e)
		}
		// An id that isn't one is refused first, as in the Node SDK.
		_, err = c.Visitor(context.Background(), "nope")
		if e := apiError(t, err); e.Status != 400 {
			t.Errorf("bad id: %+v", e)
		}
		var nilClient *Client
		if _, err := nilClient.Events(context.Background(), EventsQuery{}); apiError(t, err).Status != 0 {
			t.Errorf("nil client: %v", err)
		}
		if n := len(rt.calls()); n != 0 {
			t.Errorf("%d requests", n)
		}
	})

	t.Run("the environment, a trimmed key, and /_s and slashes off the collector", func(t *testing.T) {
		var mu sync.Mutex
		var seen []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			seen = append(seen, r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("Authorization")+" "+r.Header.Get("Accept"))
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"visitor":{"id":"` + vidA + `","caught":false}}`))
		}))
		defer srv.Close()
		t.Setenv("REGUARD_KEY", "  "+testKey+"\n")
		t.Setenv("REGUARD_COLLECTOR", srv.URL+"/_s//")
		c, err := NewClient(ClientOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if v, err := c.Visitor(context.Background(), vidA); err != nil || v.ID != vidA || v.Caught {
			t.Fatalf("visitor: %+v %v", v, err)
		}
		mu.Lock()
		defer mu.Unlock()
		if want := "GET /v1/visitors/" + vidA + " Bearer " + testKey + " application/json"; len(seen) != 1 || seen[0] != want {
			t.Errorf("requests: %q, want %q", seen, want)
		}
		if got := collectorBase(""); got != srv.URL {
			t.Errorf("collectorBase from the environment: %q", got)
		}
		t.Setenv("REGUARD_COLLECTOR", "")
		for in, want := range map[string]string{"": DefaultCollector, "https://c.example/_s/": "https://c.example", "https://c.example//": "https://c.example", "https://c.example/_s/_s": "https://c.example/_s", "https://c.example/api": "https://c.example/api"} {
			if got := collectorBase(in); got != want {
				t.Errorf("collectorBase(%q) = %q, want %q", in, got, want)
			}
		}
	})
}

func TestClientCalls(t *testing.T) {
	ctx := context.Background()

	t.Run("a visitor, every field", func(t *testing.T) {
		rt := apiAnswer(200, `{"visitor":{"id":"`+vidA+`","caught":true,"kind":"browser","labels":["reverse_engineering","unauthorized_extraction"],"stage":"enforce",
			"firstSeen":"2026-12-01T10:00:00.000Z","lastSeen":"2026-12-01T10:05:00.000Z","caughtAt":"2026-12-01T10:01:00.000Z","userAgent":"Mozilla/5.0","firstPage":"/",
			"counts":{"catches":2,"blocked":3,"wouldBlock":4,"returns":1},
			"catches":[{"rule":"extraction.claim.x","label":"unauthorized_extraction","stage":"enforce","at":"2026-12-01T10:01:00.000Z","page":null,"evidence":[{"rule":"signal.y","observed":{"pages":12}}]}],
			"returns":[{"visitor":"`+vidB+`","reason":"network_device","at":"2026-12-01T11:00:00.000Z","gapSeconds":0,"cookieCleared":true,"userAgent":null,"page":"/pricing"}],
			"linkedTo":[{"visitor":"`+vidC+`","reason":"device_id","at":"2026-12-01T09:00:00.000Z","gapSeconds":null,"cookieCleared":false}],
			"url":"https://reguard.site/app/?site=shop&tab=catches&visitor=`+vidA+`"}}`)
		v, err := apiClient(t, rt).Visitor(ctx, vidA)
		if err != nil {
			t.Fatal(err)
		}
		zero := 0
		want := &VisitorStatus{
			ID: vidA, Caught: true, Kind: "browser", Labels: []Label{LabelReverseEngineering, LabelUnauthorizedExtraction}, Stage: StageEnforce,
			FirstSeen: "2026-12-01T10:00:00.000Z", LastSeen: "2026-12-01T10:05:00.000Z", CaughtAt: "2026-12-01T10:01:00.000Z", UserAgent: "Mozilla/5.0", FirstPage: "/",
			Counts:   VisitorCounts{Catches: 2, Blocked: 3, WouldBlock: 4, Returns: 1},
			Catches:  []VisitorCatch{{Rule: "extraction.claim.x", Label: LabelUnauthorizedExtraction, Stage: StageEnforce, At: "2026-12-01T10:01:00.000Z", Evidence: []VisitorEvidence{{Rule: "signal.y", Observed: map[string]any{"pages": float64(12)}}}}},
			Returns:  []VisitorReturn{{Visitor: vidB, Reason: "network_device", At: "2026-12-01T11:00:00.000Z", GapSeconds: &zero, CookieCleared: true, Page: "/pricing"}},
			LinkedTo: []VisitorLink{{Visitor: vidC, Reason: "device_id", At: "2026-12-01T09:00:00.000Z"}},
			URL:      "https://reguard.site/app/?site=shop&tab=catches&visitor=" + vidA,
		}
		if !reflect.DeepEqual(v, want) {
			t.Errorf("got  %+v\nwant %+v", v, want)
		}
	})

	t.Run("an unknown visitor, with nulls, and a field of an unexpected type", func(t *testing.T) {
		rt := apiAnswer(200, `{"visitor":{"id":"`+vidA+`","caught":false,"kind":null,"labels":[],"stage":null,"firstSeen":null,"counts":{"catches":"many"},"catches":[],"returns":[],"linkedTo":[],"url":"u"}}`)
		v, err := apiClient(t, rt).Visitor(ctx, vidA)
		if err != nil || v.ID != vidA || v.Caught || v.Kind != "" || v.Stage != "" || v.Counts.Catches != 0 || v.URL != "u" {
			t.Errorf("%+v %v", v, err)
		}
	})

	t.Run("an events page, each event type", func(t *testing.T) {
		rt := apiAnswer(200, `{"events":[
			{"id":"evt_1","type":"visitor.caught","created":1800000000,"site":"shop","data":{"visitor":{"id":"`+vidA+`","caught":true}}},
			{"id":"evt_2","type":"visitor.escalated","created":1800000001,"site":"shop","data":{"visitor":{"id":"`+vidA+`"},"previousStage":"alert"}},
			{"id":"evt_3","type":"visitor.returned","created":1800000002,"site":"shop","data":{"visitor":{"id":"`+vidA+`"},"returned":{"visitor":"`+vidB+`","reason":"device_id","gapSeconds":42}}},
			{"id":"evt_0","type":"ping","created":1800000003,"site":"shop","data":{"message":"This webhook works."}}],"next":"evt_3","hasMore":true}`)
		page, err := apiClient(t, rt).Events(ctx, EventsQuery{After: "evt_0"})
		if err != nil || len(page.Events) != 4 || page.Next != "evt_3" || !page.HasMore {
			t.Fatalf("%+v %v", page, err)
		}
		e := page.Events
		if e[0].ID != "evt_1" || e[0].Type != EventVisitorCaught || e[0].Created != 1800000000 || e[0].Site != "shop" || e[0].Data.Visitor == nil || !e[0].Data.Visitor.Caught {
			t.Errorf("caught: %+v", e[0])
		}
		if e[1].Type != EventVisitorEscalated || e[1].Data.PreviousStage == nil || *e[1].Data.PreviousStage != "alert" {
			t.Errorf("escalated: %+v", e[1])
		}
		if r := e[2].Data.Returned; e[2].Type != EventVisitorReturned || r == nil || r.Visitor != vidB || r.GapSeconds == nil || *r.GapSeconds != 42 {
			t.Errorf("returned: %+v", e[2])
		}
		if e[3].Type != EventPing || e[3].Data.Message != "This webhook works." || e[3].Data.Visitor != nil {
			t.Errorf("ping: %+v", e[3])
		}
		empty, err := apiClient(t, apiAnswer(200, `{"events":[],"next":null,"hasMore":false}`)).Events(ctx, EventsQuery{})
		if err != nil || len(empty.Events) != 0 || empty.Next != "" || empty.HasMore {
			t.Errorf("empty: %+v %v", empty, err)
		}
	})

	t.Run("queries, encoded as URLSearchParams does", func(t *testing.T) {
		rt := apiAnswer(200, `{"events":[],"next":null,"hasMore":false}`)
		c := apiClient(t, rt)
		for _, q := range []EventsQuery{
			{},
			{Limit: 10},
			{Limit: -5},
			{Types: []string{EventVisitorReturned}},
			{Types: []string{""}},
			{After: "a b~*é&=,+/?#%"},
		} {
			if _, err := c.Events(ctx, q); err != nil {
				t.Fatal(err)
			}
		}
		var got []string
		for _, s := range rt.calls() {
			got = append(got, strings.TrimPrefix(s.URL, "https://collector.example"))
		}
		want := []string{"/v1/events", "/v1/events?limit=10", "/v1/events?limit=-5", "/v1/events?type=visitor.returned", "/v1/events?type=",
			"/v1/events?after=a+b%7E*%C3%A9%26%3D%2C%2B%2F%3F%23%25"} // what Node's URLSearchParams makes of it
		if !reflect.DeepEqual(got, want) {
			t.Errorf("got  %q\nwant %q", got, want)
		}
	})

	t.Run("the API's errors", func(t *testing.T) {
		for _, c := range []struct {
			status int
			body   string
			msg    string
		}{
			{401, `{"error":"That site key isn't valid (rotated, or for another site)."}`, "That site key isn't valid (rotated, or for another site)."},
			{429, `{"error":"Too many requests: up to 20 a second per site."}`, "Too many requests: up to 20 a second per site."},
			{503, `<html>down</html>`, "Reguard's API answered 503"},
			{500, `{"error":5}`, "Reguard's API answered 500"},
			{302, ``, "Reguard's API answered 302"},
			// A JSON body that isn't an object is taken as {}.
			{500, `null`, "Reguard's API answered 500"},
			{502, `5`, "Reguard's API answered 502"},
			{404, `"not found"`, "Reguard's API answered 404"},
			{400, `["bad"]`, "Reguard's API answered 400"},
			{403, `true`, "Reguard's API answered 403"},
		} {
			_, err := apiClient(t, apiAnswer(c.status, c.body)).Visitor(ctx, vidA)
			if e := apiError(t, err); e.Status != c.status || e.Message != c.msg || e.Unwrap() != nil {
				t.Errorf("%d %s: %+v", c.status, c.body, e)
			}
		}
	})

	t.Run("answers that can't be used", func(t *testing.T) {
		_, err := apiClient(t, apiAnswer(200, `not json`)).Events(ctx, EventsQuery{})
		var syntax *json.SyntaxError
		if e := apiError(t, err); e.Status != 0 || !errors.As(err, &syntax) {
			t.Errorf("not JSON: %+v", e)
		}
		for _, body := range []string{`{"visitor":null}`, `null`, `5`, `[]`} {
			_, err = apiClient(t, apiAnswer(200, body)).Visitor(ctx, vidA)
			if e := apiError(t, err); e.Status != 0 || !strings.Contains(e.Message, "without a visitor") {
				t.Errorf("no visitor in %s: %+v", body, e)
			}
		}
		for _, body := range []string{`null`, `5`, `[]`} {
			if p, err := apiClient(t, apiAnswer(200, body)).Events(ctx, EventsQuery{}); err != nil || len(p.Events) != 0 || p.HasMore {
				t.Errorf("events from %s: %+v %v", body, p, err)
			}
		}
	})

	t.Run("network errors, timeouts and cancellation", func(t *testing.T) {
		boom := errors.New("boom")
		failing := apiClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, boom }))
		_, err := failing.Visitor(ctx, vidA)
		if e := apiError(t, err); e.Status != 0 || !errors.Is(err, boom) || !strings.HasPrefix(e.Message, "can't reach Reguard's API: ") {
			t.Errorf("transport error: %+v", e)
		}

		refused, err := NewClient(ClientOptions{Key: testKey, Collector: "http://127.0.0.1:9"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = refused.Events(ctx, EventsQuery{})
		var urlErr *url.Error
		if e := apiError(t, err); e.Status != 0 || !errors.As(err, &urlErr) {
			t.Errorf("refused: %+v", e)
		}

		hanging := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			return nil, r.Context().Err()
		})
		slow, err := NewClient(ClientOptions{Key: testKey, Timeout: 100 * time.Millisecond, HTTPClient: &http.Client{Transport: hanging}})
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		_, err = slow.Visitor(ctx, vidA)
		if e := apiError(t, err); e.Status != 0 || !errors.Is(err, context.DeadlineExceeded) || e.Message != "Reguard's API didn't answer within 100ms" || time.Since(start) > 5*time.Second {
			t.Errorf("timeout: %+v after %v", e, time.Since(start))
		}

		canceled, cancel := context.WithCancel(ctx)
		cancel()
		_, err = slow.Events(canceled, EventsQuery{})
		if e := apiError(t, err); e.Status != 0 || !errors.Is(err, context.Canceled) || strings.Contains(e.Message, "didn't answer") {
			t.Errorf("canceled: %+v", e)
		}
		// A nil context is taken as context.Background(), not a panic.
		var none context.Context
		if v, err := apiClient(t, apiAnswer(200, `{"visitor":{"id":"`+vidA+`"}}`)).Visitor(none, vidA); err != nil || v.ID != vidA {
			t.Errorf("nil context: %+v %v", v, err)
		}
	})
}

// roundTripFunc is an http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestMiddlewareVisitorsAPI(t *testing.T) {
	ctx := context.Background()
	t.Run("the middleware's key, collector, HTTP client and timeout", func(t *testing.T) {
		rt := &recordingTransport{answer: func(r *http.Request) (int, string) {
			if strings.HasPrefix(r.URL.Path, "/v1/visitors/") {
				return 200, `{"visitor":{"id":"` + vidA + `","caught":false}}`
			}
			return 200, `{"events":[],"next":"evt_7","hasMore":false}`
		}}
		rg := mustNew(t, Options{Key: testKey, Collector: "https://collector.example/_s/", HTTPClient: &http.Client{Transport: rt}, Collect: Collect{NoRequests: true}})
		defer rg.Close(ctx)
		if v, err := rg.Visitor(ctx, vidA); err != nil || v.ID != vidA {
			t.Errorf("visitor: %+v %v", v, err)
		}
		if p, err := rg.Events(ctx, EventsQuery{After: "evt_6", Limit: 10, Types: []string{EventVisitorCaught, EventVisitorReturned}}); err != nil || p.Next != "evt_7" {
			t.Errorf("events: %+v %v", p, err)
		}
		want := []seenCall{
			{URL: "https://collector.example/v1/visitors/" + vidA, Authorization: "Bearer " + testKey},
			{URL: "https://collector.example/v1/events?after=evt_6&limit=10&type=visitor.caught%2Cvisitor.returned", Authorization: "Bearer " + testKey},
		}
		if got := rt.calls(); !reflect.DeepEqual(got, want) {
			t.Errorf("got  %+v\nwant %+v", got, want)
		}

		hanging := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			return nil, r.Context().Err()
		})
		slow := mustNew(t, Options{Key: testKey, Timeout: 100 * time.Millisecond, HTTPClient: &http.Client{Transport: hanging}, Collect: Collect{NoRequests: true}})
		defer slow.Close(ctx)
		if _, err := slow.Visitor(ctx, vidA); apiError(t, err).Message != "Reguard's API didn't answer within 100ms" {
			t.Errorf("timeout: %v", err)
		}

		// Like every call the middleware makes to Reguard, a redirect isn't followed (the key stays put).
		hops := 0
		redirecting := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			hops++ // RoundTrip runs in the caller's goroutine
			return &http.Response{StatusCode: 302, Header: http.Header{"Location": {"https://elsewhere.example/"}}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
		})
		moved := mustNew(t, Options{Key: testKey, HTTPClient: &http.Client{Transport: redirecting}, Collect: Collect{NoRequests: true}})
		defer moved.Close(ctx)
		if _, err := moved.Visitor(ctx, vidA); apiError(t, err).Status != 302 || hops != 1 {
			t.Errorf("redirect: %v after %d requests", err, hops)
		}
	})

	t.Run("off without a valid key", func(t *testing.T) {
		t.Setenv("REGUARD_KEY", "")
		var nilRg *Reguard
		withoutKey := mustNew(t, Options{})
		t.Setenv("REGUARD_KEY", "nope nope")
		notAKey := mustNew(t, Options{})
		for _, rg := range []*Reguard{withoutKey, notAKey, nilRg} {
			_, err := rg.Visitor(ctx, vidA)
			if e := apiError(t, err); e.Status != 0 || e.Message != "reguard is off here: no valid REGUARD_KEY" {
				t.Errorf("visitor: %+v", e)
			}
			_, err = rg.Events(ctx, EventsQuery{})
			if e := apiError(t, err); e.Status != 0 || e.Message != "reguard is off here: no valid REGUARD_KEY" {
				t.Errorf("events: %+v", e)
			}
		}
	})
}

// whSign is a Reguard-Signature header: t as written, then a v1 for each MAC.
func whSign(t string, macs ...[]byte) string {
	h := "t=" + t
	for _, m := range macs {
		h += ",v1=" + hex.EncodeToString(m)
	}
	return h
}

func TestVerifyWebhook(t *testing.T) {
	t.Setenv("REGUARD_WEBHOOK_SECRET", "")
	const secret = "rgwh_test"
	const ts = int64(1_800_000_000)
	at := time.Unix(ts, 0)
	body := []byte(`{"id":"evt_9","type":"visitor.returned","created":1800000000,"site":"shop","data":{"visitor":{"id":"` + vidA + `","caught":true,"labels":["reverse_engineering"]},"returned":{"visitor":"` + vidB + `","reason":"network_device","gapSeconds":12,"cookieCleared":true}}}`)
	good := sign.WebhookMAC(secret, ts, body)
	header := whSign("1800000000", good)
	code := func(e *Event, err error) string {
		t.Helper()
		if err == nil {
			return "ok"
		}
		var we *WebhookError
		if !errors.As(err, &we) || e != nil {
			t.Fatalf("not a *WebhookError: %#v", err)
		}
		if !strings.HasPrefix(err.Error(), "reguard: ") || we.Message == "" {
			t.Errorf("error text: %q", err.Error())
		}
		return we.Code
	}

	t.Run("the event, typed", func(t *testing.T) {
		e, err := VerifyWebhook(body, header, secret, WithNow(at))
		if err != nil {
			t.Fatal(err)
		}
		if e.ID != "evt_9" || e.Type != EventVisitorReturned || e.Created != ts || e.Site != "shop" || e.Data.Visitor == nil || e.Data.Visitor.ID != vidA ||
			e.Data.Returned == nil || e.Data.Returned.Visitor != vidB || *e.Data.Returned.GapSeconds != 12 || !e.Data.Returned.CookieCleared {
			t.Errorf("%+v", e)
		}
	})

	t.Run("the secret from REGUARD_WEBHOOK_SECRET, unless one is passed", func(t *testing.T) {
		t.Setenv("REGUARD_WEBHOOK_SECRET", secret)
		if got := code(VerifyWebhook(body, header, "", WithNow(at))); got != "ok" {
			t.Errorf("from the environment: %s", got)
		}
		if got := code(VerifyWebhook(body, header, "rgwh_other", WithNow(at))); got != WebhookBadSignature {
			t.Errorf("passed: %s", got)
		}
	})

	t.Run("checked in order", func(t *testing.T) {
		zeros := make([]byte, 32)
		for _, c := range []struct {
			why    string
			body   string
			header string
			secret string
			want   string
		}{
			{"no secret, no header", string(body), "", "", WebhookMissingSecret},
			{"no header, not JSON", "nope", "", secret, WebhookMissingSignature},
			{"malformed and old", string(body), "t=1", secret, WebhookMalformedSignature},
			{"expired and a bad signature", string(body), whSign("1", zeros), secret, WebhookExpired},
			{"a bad signature and not JSON", "nope", whSign("1800000000", zeros), secret, WebhookBadSignature},
		} {
			if got := code(VerifyWebhook([]byte(c.body), c.header, c.secret, WithNow(at))); got != c.want {
				t.Errorf("%s: %s, want %s", c.why, got, c.want)
			}
		}
	})

	t.Run("the header, read as the Node SDK reads it", func(t *testing.T) {
		raw := hex.EncodeToString(good)
		for _, c := range []struct {
			why    string
			header string
			want   string
		}{
			{"spaces around everything", " t = 1800000000 , v1 = " + raw + " ", "ok"},
			{"leading zeros: signed over the number", whSign("01800000000", good), "ok"},
			{"leading zeros: not over the digits as written", whSign("01800000000", sign.MAC(secret, "01800000000."+string(body))), WebhookBadSignature},
			{"the last good t counts", "t=1,t=1800000000,t=abc,v1=" + raw, "ok"},
			{"anything else is ignored", "=x,junk,v0=deadbeef,t=1800000000,x=1,v1=" + raw, "ok"},
			{"a second signature", whSign("1800000000", make([]byte, 32), good), "ok"},
			{"uppercase hex isn't a signature", "t=1800000000,v1=" + strings.ToUpper(raw), WebhookMalformedSignature},
			{"13 digits isn't a time", "t=0001800000000,v1=" + raw, WebhookMalformedSignature},
			{"no t", "v1=" + raw, WebhookMalformedSignature},
			{"no v1", "t=1800000000", WebhookMalformedSignature},
			{"an = in the signature", "t=1800000000,v1=" + raw + "=", WebhookMalformedSignature},
		} {
			if got := code(VerifyWebhook(body, c.header, secret, WithNow(at))); got != c.want {
				t.Errorf("%s (%s): %s, want %s", c.why, c.header, got, c.want)
			}
		}
	})

	t.Run("tolerance", func(t *testing.T) {
		for _, c := range []struct {
			opts []WebhookOption
			now  int64
			want string
		}{
			{nil, ts + 300, "ok"},
			{nil, ts - 300, "ok"},
			{nil, ts + 301, WebhookExpired},
			{[]WebhookOption{WithTolerance(10 * time.Second)}, ts + 10, "ok"},
			{[]WebhookOption{WithTolerance(10 * time.Second)}, ts - 11, WebhookExpired},
			{[]WebhookOption{WithTolerance(1500 * time.Millisecond)}, ts + 1, "ok"},
			{[]WebhookOption{WithTolerance(1500 * time.Millisecond)}, ts + 2, WebhookExpired},
			{[]WebhookOption{WithTolerance(0)}, ts + 86_400*365, "ok"},
			{[]WebhookOption{WithTolerance(-time.Second)}, ts + 86_400, "ok"},
			{[]WebhookOption{nil, WithTolerance(time.Minute)}, ts + 61, WebhookExpired},
		} {
			if got := code(VerifyWebhook(body, header, secret, append(c.opts, WithNow(time.Unix(c.now, 0)))...)); got != c.want {
				t.Errorf("%d s off with %d options: %s, want %s", c.now-ts, len(c.opts), got, c.want)
			}
		}
		_, err := VerifyWebhook(body, header, secret, WithNow(time.Unix(ts+301, 0)))
		if !strings.Contains(err.Error(), "signed 301 s from now, more than the 300 s allowed") {
			t.Errorf("message: %v", err)
		}
		// The clock, by default.
		now := time.Now().Unix()
		if got := code(VerifyWebhook(body, whSign(strconv.FormatInt(now, 10), sign.WebhookMAC(secret, now, body)), secret)); got != "ok" {
			t.Errorf("signed now: %s", got)
		}
		if got := code(VerifyWebhook(body, whSign("1", sign.WebhookMAC(secret, 1, body)), secret)); got != WebhookExpired {
			t.Errorf("signed in 1970, checked now: %s", got)
		}
	})

	t.Run("the body", func(t *testing.T) {
		for _, c := range []struct {
			body string
			want string
		}{
			{"[1]", WebhookBadPayload},
			{`"evt_1"`, WebhookBadPayload},
			{"null", WebhookBadPayload},
			{"5", WebhookBadPayload},
			{`{"id":5,"type":"ping"}`, WebhookBadPayload},
			{`{"id":"evt_1"}`, WebhookBadPayload},
			{`{"id":"evt_1","type":null}`, WebhookBadPayload},
			{`{"ID":"evt_1","type":"ping"}`, WebhookBadPayload},
			{`{"id":"evt_1","type":"ping"} x`, WebhookBadPayload},
			{`{"id":"evt_1","type":"ping","created":"later","data":{"message":"hi"}}`, "ok"},
			{"\xef\xbb\xbf" + `{"id":"evt_1","type":"ping"}`, "ok"},
		} {
			b := []byte(c.body)
			e, err := VerifyWebhook(b, whSign("1800000000", sign.WebhookMAC(secret, ts, b)), secret, WithNow(at))
			if got := code(e, err); got != c.want {
				t.Errorf("%q: %s, want %s", c.body, got, c.want)
			}
		}
		// A field of an unexpected type is left out; the id and type are exactly those keys.
		b := []byte(`{"id":"evt_1","ID":"evt_2","type":"ping","Type":"other","created":"later","data":{"message":"hi"}}`)
		e, err := VerifyWebhook(b, whSign("1800000000", sign.WebhookMAC(secret, ts, b)), secret, WithNow(at))
		if err != nil || e.ID != "evt_1" || e.Type != EventPing || e.Created != 0 || e.Data.Message != "hi" {
			t.Errorf("%+v %v", e, err)
		}
	})

	t.Run("in a net/http handler", func(t *testing.T) {
		var mu sync.Mutex
		var got []string
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "unreadable", http.StatusBadRequest)
				return
			}
			e, err := VerifyWebhook(raw, r.Header.Get("Reguard-Signature"), secret, WithNow(at))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			got = append(got, e.ID)
			mu.Unlock()
		})
		srv := httptest.NewServer(h)
		defer srv.Close()
		for _, sig := range []string{header, "", whSign("1800000000", make([]byte, 32))} {
			req, _ := http.NewRequest("POST", srv.URL, strings.NewReader(string(body)))
			if sig != "" {
				req.Header.Set("Reguard-Signature", sig)
			}
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			want := http.StatusBadRequest
			if sig == header {
				want = http.StatusOK
			}
			if res.StatusCode != want {
				t.Errorf("%q: %d, want %d", sig, res.StatusCode, want)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if len(got) != 1 || got[0] != "evt_9" {
			t.Errorf("handled %v", got)
		}
	})
}
