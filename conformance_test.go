package reguard

// Conformance with the Node SDK: vectors.json holds what the Node implementation answers for a fixed
// set of inputs (generated from the Node SDK by scripts/sdk-vectors.ts, never edited by hand). Every
// section must match, and TestConformanceCoversEverySection fails when a section appears that no
// test here reads. The vectors name options by their Node paths; options.json maps them to Go.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"reguard.site/reguard/internal/sign"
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
		Why   string          `json:"why"`
		Token string          `json:"token"`
		Site  string          `json:"site"`
		Sid   *string         `json:"sid"`
		Out   *verdictPayload `json:"out"`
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

	NormalizeIP []struct {
		Token string  `json:"token"`
		Out   *string `json:"out"`
	} `json:"normalizeIp"`
	ClientAddress []struct {
		Why       string            `json:"why"`
		Peer      string            `json:"peer"`
		Headers   map[string]string `json:"headers"`
		Framework *string           `json:"framework"`
		Mode      any               `json:"mode"`
		Platform  *string           `json:"platform"`
		Out       struct {
			Address  string `json:"address"`
			Internal bool   `json:"internal"`
			Via      string `json:"via"`
		} `json:"out"`
	} `json:"clientAddress"`
	AddressRanges struct {
		Cloudflare          []string `json:"cloudflare"`
		Cloudfront          []string `json:"cloudfront"`
		NonPublic           []string `json:"nonPublic"`
		PortSuffixedHeaders []string `json:"portSuffixedHeaders"`
	} `json:"addressRanges"`
	CanonicalPath []struct {
		Target string `json:"target"`
		Out    struct {
			Raw     string `json:"raw"`
			Decoded string `json:"decoded"`
		} `json:"out"`
	} `json:"canonicalPath"`
	AddressKey []struct {
		Address string `json:"address"`
		Out     string `json:"out"`
	} `json:"addressKey"`
	PresentsAsBrowser []struct {
		Why     string            `json:"why"`
		Headers map[string]string `json:"headers"`
		Out     bool              `json:"out"`
	} `json:"presentsAsBrowser"`
	PathRules []struct {
		Patterns []string `json:"patterns"`
		Target   string   `json:"target"`
		Either   bool     `json:"either"`
		Both     bool     `json:"both"`
	} `json:"pathRules"`
	ConfigErrors []struct {
		Options map[string]any `json:"options"`
		Error   *struct {
			Option string `json:"option"`
			Code   string `json:"code"`
		} `json:"error"`
	} `json:"configErrors"`
	ConfigValid []struct {
		Options map[string]any `json:"options"`
		Out     map[string]any `json:"out"`
	} `json:"configValid"`
	Flagged []struct {
		Claims   []Claim `json:"claims"`
		Labels   any     `json:"labels"`
		MinStage string  `json:"minStage"`
		Out      bool    `json:"out"`
	} `json:"flagged"`
	Answers []struct {
		Reason string `json:"reason"`
		HTML   bool   `json:"html"`
		Ctx    struct {
			Host    string `json:"host"`
			Visitor string `json:"visitor"`
			Contact string `json:"contact"`
		} `json:"ctx"`
		Out struct {
			ContentType string  `json:"contentType"`
			Body        string  `json:"body"`
			CSP         *string `json:"csp"`
		} `json:"out"`
	} `json:"answers"`
	AnswerHost []struct {
		Headers map[string]string `json:"headers"`
		Out     *string           `json:"out"`
	} `json:"answerHost"`
	CSPNonce []struct {
		CSP string  `json:"csp"`
		Out *string `json:"out"`
	} `json:"cspNonce"`
	RenderScriptTag []struct {
		Collect      map[string]any `json:"collect"`
		Fresh        int            `json:"fresh"`
		CookieDomain string         `json:"cookieDomain"`
		Nonce        string         `json:"nonce"`
		Out          string         `json:"out"`
	} `json:"renderScriptTag"`
	TestCookie []struct {
		Sid      string  `json:"sid"`
		Claims   []Claim `json:"claims"`
		IssuedAt int64   `json:"issuedAt"`
		Visitor  string  `json:"visitor"`
		Out      string  `json:"out"`
	} `json:"testCookie"`

	VerdictVisitor []struct {
		Cookie  string  `json:"cookie"`
		Now     int64   `json:"now"`
		Visitor *string `json:"visitor"`
	} `json:"verdictVisitor"`
	PushedVisitor []struct {
		Reply   json.RawMessage `json:"reply"`
		Cookie  string          `json:"cookie"`
		Visitor *string         `json:"visitor"`
	} `json:"pushedVisitor"`
	WebhookSignature struct {
		Secret   string `json:"secret"`
		Previous string `json:"previous"`
		Cases    []struct {
			Name      string   `json:"name"`
			Payload   string   `json:"payload"`
			Header    *string  `json:"header"`
			Secret    *string  `json:"secret"`
			Now       int64    `json:"now"`
			Tolerance *float64 `json:"tolerance"`
			Out       struct {
				OK   bool   `json:"ok"`
				ID   string `json:"id"`
				Code string `json:"code"`
			} `json:"out"`
		} `json:"cases"`
	} `json:"webhookSignature"`
	APIRequests []struct {
		Call string `json:"call"`
		Args struct {
			ID    string   `json:"id"`
			After string   `json:"after"`
			Limit int      `json:"limit"`
			Types []string `json:"types"`
		} `json:"args"`
		Collector string `json:"collector"`
		Out       struct {
			Request *struct {
				URL           string `json:"url"`
				Authorization string `json:"authorization"`
			} `json:"request"`
			Error int `json:"error"`
		} `json:"out"`
	} `json:"apiRequests"`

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
		Scenarios []scenarioVector `json:"scenarios"`
	} `json:"middleware"`
}

// verdictPayload is a verdict as its signed payload carries it (what Node's verifyVerdict returns):
// the visitor is "vid" there, and any value, where Verdict.Visitor keeps only a visitor id.
type verdictPayload struct {
	V       int     `json:"v"`
	Sid     string  `json:"sid"`
	Site    string  `json:"site"`
	Outcome string  `json:"outcome"`
	Claims  []Claim `json:"claims"`
	Exp     int64   `json:"exp"`
	Vid     any     `json:"vid"`
}

// verdict is the Verdict a payload reads as.
func (p verdictPayload) verdict() *Verdict {
	claims := p.Claims
	if claims == nil {
		claims = []Claim{}
	}
	return &Verdict{V: p.V, Sid: p.Sid, Site: p.Site, Outcome: p.Outcome, Claims: claims, Exp: p.Exp, Visitor: visitorIDOf(p.Vid)}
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

type scenarioVector struct {
	Why     string         `json:"why"`
	Options map[string]any `json:"options"`
	Peer    string         `json:"peer"`
	Steps   []struct {
		Method  string            `json:"method"`
		Path    string            `json:"path"`
		Headers map[string]string `json:"headers"`
		App     struct {
			Status      int    `json:"status"`
			ContentType string `json:"contentType"`
			Body        string `json:"body"`
		} `json:"app"`
	} `json:"steps"`
	Expect []scenarioResult `json:"expect"`
}

type scenarioResult struct {
	Status     int     `json:"status"`
	AppRan     bool    `json:"appRan"`
	RetryAfter *string `json:"retryAfter"`
	Code       *string `json:"code"`
	Decision   *struct {
		Reason string `json:"reason"`
		DryRun bool   `json:"dryRun"`
	} `json:"decision"`
}

// conformanceFile reads a file of the shared conformance suite. A standalone copy of this module
// carries it in testdata/; the monorepo keeps the source of truth beside the other SDKs.
func conformanceFile(name string) ([]byte, error) {
	raw, err := os.ReadFile("testdata/" + name)
	if errors.Is(err, fs.ErrNotExist) {
		raw, err = os.ReadFile("../conformance/" + name)
	}
	return raw, err
}

var (
	vectorsOnce sync.Once
	vectorsRaw  []byte
	vectorsData *vectorFile
	vectorsErr  error
)

func loadVectors(t *testing.T) *vectorFile {
	t.Helper()
	vectorsOnce.Do(func() {
		vectorsRaw, vectorsErr = conformanceFile("vectors.json")
		if vectorsErr != nil {
			return
		}
		vectorsData = &vectorFile{}
		vectorsErr = json.Unmarshal(vectorsRaw, vectorsData)
	})
	if vectorsErr != nil {
		t.Fatalf("vectors: %v (they are generated from the Node SDK)", vectorsErr)
	}
	return vectorsData
}

// optionTable is options.json: each option's Node path and its Go path.
type optionTable struct {
	ErrorCodes []string `json:"errorCodes"`
	Options    []struct {
		Node string `json:"node"`
		Go   string `json:"go"`
	} `json:"options"`
}

var (
	optionsOnce sync.Once
	optionsData *optionTable
	optionsErr  error
)

func loadOptionTable(t *testing.T) *optionTable {
	t.Helper()
	optionsOnce.Do(func() {
		raw, err := conformanceFile("options.json")
		if err != nil {
			optionsErr = err
			return
		}
		optionsData = &optionTable{}
		optionsErr = json.Unmarshal(raw, optionsData)
	})
	if optionsErr != nil {
		t.Fatalf("options.json: %v", optionsErr)
	}
	return optionsData
}

// goPath is the Go path of a Node option path; false when options.json doesn't list it.
func (o *optionTable) goPath(node string) (string, bool) {
	for _, x := range o.Options {
		if x.Node == node {
			return x.Go, true
		}
	}
	return "", false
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
			if want := c.Out.verdict(); got == nil || !reflect.DeepEqual(normalized(t, got), normalized(t, want)) {
				t.Errorf("%s: got %s, want %s", c.Why, jsonOf(got), jsonOf(want))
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

// TestConformanceCoversEverySection fails when vectors.json gains a section no test here reads.
func TestConformanceCoversEverySection(t *testing.T) {
	loadVectors(t)
	var top map[string]json.RawMessage
	if err := json.Unmarshal(vectorsRaw, &top); err != nil {
		t.Fatal(err)
	}
	var mw map[string]json.RawMessage
	if err := json.Unmarshal(top["middleware"], &mw); err != nil {
		t.Fatal(err)
	}
	covered := map[string]bool{
		"generatedBy": true, "site": true, "secret": true, "key": true, "now": true,
		"parseSiteKey": true, "cookieValue": true, "verdicts": true, "resolveCollect": true, "skipMatcher": true,
		"collectAttributes": true, "normalizeEndpoint": true, "privateUrl": true, "values": true, "describeExchange": true,
		"isApiLike": true, "isSpeculative": true, "toolOf": true, "browserIncoherence": true, "watchworthy": true,
		"paths": true, "allowance": true, "hmac": true, "normalizeIp": true, "clientAddress": true, "addressRanges": true, "canonicalPath": true,
		"addressKey": true, "presentsAsBrowser": true, "pathRules": true, "configErrors": true, "configValid": true, "flagged": true, "answers": true, "answerHost": true, "cspNonce": true,
		"renderScriptTag": true, "testCookie": true, "verdictVisitor": true, "pushedVisitor": true,
		"webhookSignature": true, "apiRequests": true, "middleware": true,
	}
	for k := range top {
		if !covered[k] {
			t.Errorf("vectors.json section %q has no Go test", k)
		}
	}
	for k := range mw {
		switch k {
		case "scriptTags", "inject", "proxy", "proxyAddressesOff", "summaries", "scenarios":
		default:
			t.Errorf("vectors.json section middleware.%q has no Go test", k)
		}
	}
}

func TestConformanceAddressesAndPaths(t *testing.T) {
	v := loadVectors(t)
	t.Run("normalizeIp", func(t *testing.T) {
		for _, c := range v.NormalizeIP {
			want := ""
			if c.Out != nil {
				want = *c.Out
			}
			if got := normalizeIP(c.Token); got != want {
				t.Errorf("%q: got %q, want %q", c.Token, got, want)
			}
		}
	})
	t.Run("addressRanges", func(t *testing.T) {
		r := v.AddressRanges
		for name, pair := range map[string][2][]string{
			"cloudflare": {cloudflareRanges, r.Cloudflare}, "cloudfront": {cloudfrontRanges, r.Cloudfront},
			"nonPublic": {nonPublicRanges, r.NonPublic}, "portSuffixedHeaders": {portSuffixedHeaders, r.PortSuffixedHeaders},
		} {
			if !slices.Equal(pair[0], pair[1]) {
				t.Errorf("%s: Go has %v, the vectors %v", name, pair[0], pair[1])
			}
		}
	})
	t.Run("clientAddress", func(t *testing.T) {
		for _, c := range v.ClientAddress {
			if c.Framework != nil {
				// Go has no framework step: no router resolves an address Reguard could read (Go code
				// rewrites the peer itself, or sets ClientIP).
				t.Logf("skip %q: no framework step in Go", c.Why)
				continue
			}
			opt, skip := clientIPFromNode(c.Mode)
			if skip != "" {
				t.Fatalf("%s: %s", c.Why, skip)
			}
			mode, err := checkClientIP(opt)
			if err != nil {
				t.Fatalf("%s: %v", c.Why, err)
			}
			platform := ""
			if c.Platform != nil {
				platform = *c.Platform
			}
			headers := c.Headers
			req := addressRequest{peer: c.Peer, header: func(n string) (string, bool) {
				s, ok := headers[strings.ToLower(n)]
				return s, ok
			}}
			got := resolveClientAddress(req, mode, platform)
			if got.address != c.Out.Address || got.internal != c.Out.Internal || got.via != c.Out.Via {
				t.Errorf("%s: got %+v, want %+v", c.Why, got, c.Out)
			}
		}
	})
	t.Run("canonicalPath", func(t *testing.T) {
		for _, c := range v.CanonicalPath {
			if got := canonicalPath(c.Target); got.raw != c.Out.Raw || got.decoded != c.Out.Decoded {
				t.Errorf("%q: got %+v, want %+v", c.Target, got, c.Out)
			}
		}
	})
	t.Run("pathRules", func(t *testing.T) {
		// either: a protection (Require, Collect.Skip, Ignore: protectionMatcher, ignoring case);
		// both: an exemption (Block.Allow: skipMatcher, exact).
		for _, c := range v.PathRules {
			p := canonicalPath(c.Target)
			if either, both := matchesEither(protectionMatcher(c.Patterns), p), matchesBoth(skipMatcher(c.Patterns), p); either != c.Either || both != c.Both {
				t.Errorf("%v %q: got either %v both %v, want %v %v", c.Patterns, c.Target, either, both, c.Either, c.Both)
			}
		}
	})
	t.Run("addressKey", func(t *testing.T) {
		if len(v.AddressKey) == 0 {
			t.Fatal("no addressKey vectors")
		}
		for _, c := range v.AddressKey {
			if got := addressKey(c.Address); got != c.Out {
				t.Errorf("%q: got %q, want %q", c.Address, got, c.Out)
			}
		}
	})
	t.Run("presentsAsBrowser", func(t *testing.T) {
		if len(v.PresentsAsBrowser) == 0 {
			t.Fatal("no presentsAsBrowser vectors")
		}
		for _, c := range v.PresentsAsBrowser {
			h := c.Headers
			got := presentsAsBrowser(browserHeaders{UserAgent: h["user-agent"], AcceptLanguage: h["accept-language"], Accept: h["accept"], SecFetchMode: h["sec-fetch-mode"], SecFetchDest: h["sec-fetch-dest"], SecChUa: h["sec-ch-ua"]})
			if got != c.Out {
				t.Errorf("%s: got %v, want %v", c.Why, got, c.Out)
			}
			// The same headers on a request, as the middleware reads them.
			r := httptest.NewRequest("GET", "/", nil)
			for k, val := range h {
				r.Header.Set(k, val)
			}
			if got := presentsAsBrowser(requestBrowserHeaders(r, nil)); got != c.Out {
				t.Errorf("%s, from a request: got %v, want %v", c.Why, got, c.Out)
			}
		}
	})
}

func TestConformanceVerdictsAndAnswers(t *testing.T) {
	v := loadVectors(t)
	t.Run("flagged", func(t *testing.T) {
		for _, c := range v.Flagged {
			var labels []Label
			switch x := c.Labels.(type) {
			case string: // Node takes one label as a string; Go always a slice
				labels = []Label{Label(x)}
			case []any:
				labels = []Label{}
				for _, l := range x {
					labels = append(labels, Label(l.(string)))
				}
			}
			verdict := &Verdict{V: 1, Sid: "s", Site: v.Site, Outcome: "review", Claims: c.Claims, Exp: v.Now}
			if got := verdict.Flagged(labels, Stage(c.MinStage)); got != c.Out {
				t.Errorf("%s labels %v minStage %q: got %v", jsonOf(c.Claims), c.Labels, c.MinStage, got)
			}
		}
	})
	t.Run("answers", func(t *testing.T) {
		if len(v.Answers) == 0 {
			t.Fatal("no answers vectors")
		}
		for _, c := range v.Answers {
			// csp goes with the HTML answers only: absent in the vector is "" here.
			wantCSP := ""
			if c.Out.CSP != nil {
				if wantCSP = *c.Out.CSP; wantCSP == "" {
					t.Fatalf("%s html=%v %+v: an empty csp in the vector", c.Reason, c.HTML, c.Ctx)
				}
			}
			ctx := answerContext{host: c.Ctx.Host, visitor: c.Ctx.Visitor, contact: c.Ctx.Contact}
			ct, body, csp := defaultAnswer(Reason(c.Reason), c.HTML, ctx)
			if ct != c.Out.ContentType || body != c.Out.Body || csp != wantCSP {
				t.Errorf("%s html=%v %+v:\n got %s %q %s\nwant %s %q %s", c.Reason, c.HTML, c.Ctx, ct, csp, body, c.Out.ContentType, wantCSP, c.Out.Body)
			}
		}
	})
	t.Run("answerHost", func(t *testing.T) {
		if len(v.AnswerHost) == 0 {
			t.Fatal("no answerHost vectors")
		}
		for _, c := range v.AnswerHost {
			want := ""
			if c.Out != nil {
				want = *c.Out
			}
			// Go keeps the Host header in r.Host, never in r.Header.
			r := &http.Request{Method: "GET", Header: http.Header{}, Host: c.Headers["host"]}
			for k, val := range c.Headers {
				if k != "host" {
					r.Header.Set(k, val)
				}
			}
			if got := answerHost(r); got != want {
				t.Errorf("%v: got %q, want %q", c.Headers, got, want)
			}
		}
	})
	t.Run("cspNonce", func(t *testing.T) {
		for _, c := range v.CSPNonce {
			want := ""
			if c.Out != nil {
				want = *c.Out
			}
			if got := cspNonce(c.CSP); got != want {
				t.Errorf("%q: got %q, want %q", c.CSP, got, want)
			}
		}
	})
	t.Run("renderScriptTag", func(t *testing.T) {
		for _, c := range v.RenderScriptTag {
			collect := resolveCollectValue(c.Collect, func(m string) { t.Errorf("collect %v: %s", c.Collect, m) })
			got := renderScriptTag(tagSettings{site: v.Site, collect: collect, fresh: c.Fresh, cookieDomain: c.CookieDomain}, c.Nonce)
			if got != c.Out {
				t.Errorf("%+v:\n got %s\nwant %s", c, got, c.Out)
			}
		}
	})
	t.Run("testCookie", func(t *testing.T) {
		// reguardtest.Cookie (tested against the same vectors in its own package) is this builder.
		key := parseSiteKey(v.Key)
		for _, c := range v.TestCookie {
			claims := make([]sign.Claim, len(c.Claims))
			for i, cl := range c.Claims {
				claims[i] = sign.Claim{Rule: cl.Rule, Label: string(cl.Label), Stage: string(cl.Stage)}
			}
			if got := sign.TestCookie(key.Secret, key.Site, c.Sid, claims, c.IssuedAt, c.Visitor); got != c.Out {
				t.Errorf("%s:\n got %s\nwant %s", c.Sid, got, c.Out)
			}
		}
	})
}

// ---------------------------------------------------------------------------------------------
// 0.9: the visitor on verdicts, webhook signatures, and the visitors API's requests
// ---------------------------------------------------------------------------------------------

// seenCall is a request as an http.RoundTripper saw it.
type seenCall struct{ URL, Authorization string }

// recordingTransport records each request and answers it with answer (status, JSON body).
type recordingTransport struct {
	mu     sync.Mutex
	seen   []seenCall
	answer func(*http.Request) (int, string)
}

func (rt *recordingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rt.mu.Lock()
	rt.seen = append(rt.seen, seenCall{URL: r.URL.String(), Authorization: r.Header.Get("Authorization")})
	rt.mu.Unlock()
	status, body := rt.answer(r)
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func (rt *recordingTransport) calls() []seenCall {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return append([]seenCall(nil), rt.seen...)
}

func TestConformanceVisitorsAndWebhooks(t *testing.T) {
	v := loadVectors(t)
	orEmpty := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}

	t.Run("verdictVisitor", func(t *testing.T) {
		if len(v.VerdictVisitor) == 0 {
			t.Fatal("no verdictVisitor vectors")
		}
		for _, c := range v.VerdictVisitor {
			token, _ := cookieValue(c.Cookie, verdictCookie)
			sid, hasSid := cookieValue(c.Cookie, sessionCookie)
			got := verifyVerdict(v.Secret, token, v.Site, sid, hasSid, c.Now)
			if want := orEmpty(c.Visitor); got == nil || got.Visitor != want {
				t.Errorf("%s at %d: got %s, want visitor %q", c.Cookie, c.Now, jsonOf(got), want)
			}
		}
	})

	t.Run("pushedVisitor", func(t *testing.T) {
		if len(v.PushedVisitor) == 0 {
			t.Fatal("no pushedVisitor vectors")
		}
		for _, c := range v.PushedVisitor {
			// The collector answers the batch of summaries with this reply; the next request of the
			// session gets the verdict it pushed.
			col := newTestCollector(t)
			col.answer(200, c.Reply)
			var mu sync.Mutex
			var seen []*Verdict
			base, rg := app(t, col, Options{Key: v.Key, FlushInterval: time.Hour}, func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				seen = append(seen, FromRequest(r))
				mu.Unlock()
			})
			get(t, base, map[string]string{"cookie": c.Cookie})
			if err := rg.Flush(context.Background()); err != nil {
				t.Fatal(err)
			}
			if len(col.find("/_s/v1/server")) != 1 {
				t.Fatalf("%s: no batch reached the collector", c.Reply)
			}
			get(t, base, map[string]string{"cookie": c.Cookie})
			mu.Lock()
			got := append([]*Verdict(nil), seen...)
			mu.Unlock()
			if want := orEmpty(c.Visitor); len(got) != 2 || got[0] != nil || got[1] == nil || got[1].Source != SourceServer || got[1].Visitor != want {
				t.Errorf("%s with %q: got %s, want a server verdict for visitor %q", c.Reply, c.Cookie, jsonOf(got), want)
			}
		}
	})

	t.Run("webhookSignature", func(t *testing.T) {
		t.Setenv("REGUARD_WEBHOOK_SECRET", "") // a null secret is no secret at all
		if len(v.WebhookSignature.Cases) == 0 {
			t.Fatal("no webhookSignature vectors")
		}
		for _, c := range v.WebhookSignature.Cases {
			opts := []WebhookOption{WithNow(time.Unix(c.Now, 0))}
			if c.Tolerance != nil {
				opts = append(opts, WithTolerance(time.Duration(*c.Tolerance*float64(time.Second))))
			}
			e, err := VerifyWebhook([]byte(c.Payload), orEmpty(c.Header), orEmpty(c.Secret), opts...)
			var werr *WebhookError
			switch {
			case c.Out.OK && (err != nil || e == nil || e.ID != c.Out.ID):
				t.Errorf("%s: got %s, %v; want event %s", c.Name, jsonOf(e), err, c.Out.ID)
			case !c.Out.OK && (e != nil || !errors.As(err, &werr) || werr.Code != c.Out.Code):
				t.Errorf("%s: got %s, %v; want %s", c.Name, jsonOf(e), err, c.Out.Code)
			}
		}
	})

	t.Run("apiRequests", func(t *testing.T) {
		if len(v.APIRequests) == 0 {
			t.Fatal("no apiRequests vectors")
		}
		for _, c := range v.APIRequests {
			rt := &recordingTransport{answer: func(r *http.Request) (int, string) {
				if id := strings.TrimPrefix(r.URL.Path, "/v1/visitors/"); id != r.URL.Path {
					return 200, `{"visitor":{"id":"` + id + `","caught":false}}`
				}
				return 200, `{"events":[],"next":null,"hasMore":false}`
			}}
			client, err := NewClient(ClientOptions{Key: v.Key, Collector: c.Collector, HTTPClient: &http.Client{Transport: rt}})
			if err != nil {
				t.Fatal(err)
			}
			switch c.Call {
			case "visitor":
				_, err = client.Visitor(context.Background(), c.Args.ID)
			case "events":
				_, err = client.Events(context.Background(), EventsQuery{After: c.Args.After, Limit: c.Args.Limit, Types: c.Args.Types})
			default:
				t.Fatalf("unknown call %q", c.Call)
			}
			calls := rt.calls()
			if want := c.Out.Request; want != nil {
				if err != nil || len(calls) != 1 || calls[0] != (seenCall{URL: want.URL, Authorization: want.Authorization}) {
					t.Errorf("%s %+v: got %+v (%v), want %+v", c.Call, c.Args, calls, err, *want)
				}
				continue
			}
			var apiErr *APIError
			if !errors.As(err, &apiErr) || apiErr.Status != c.Out.Error || len(calls) != 0 {
				t.Errorf("%s %+v: got %v after %d requests, want an APIError %d without a request", c.Call, c.Args, err, len(calls), c.Out.Error)
			}
		}
	})
}

// ---------------------------------------------------------------------------------------------
// Options, from the vectors' Node names (through options.json)
// ---------------------------------------------------------------------------------------------

// fromNode builds Options from options written the Node way. skip says why an input can't be
// written in Go at all (Go's compiler refuses it), so there is nothing to check.
func fromNode(table *optionTable, in map[string]any) (opts Options, skip string) {
	for k, v := range in {
		if _, ok := table.goPath(k); !ok {
			return opts, fmt.Sprintf("%q isn't an option: Options has no such field, so it can't compile", k)
		}
		wrong := func(goType string) string {
			return fmt.Sprintf("%s is %s in the vector: Go's compiler refuses it for a %s", k, jsonOf(v), goType)
		}
		switch k {
		case "forward":
			return opts, "forward was removed in 0.8: Options has no NoForward field, so it can't compile"
		case "key", "previousKey", "collector", "cookieDomain", "sourceMaps":
			s, ok := v.(string)
			if !ok {
				return opts, wrong("string")
			}
			switch k {
			case "key":
				opts.Key = s
			case "previousKey":
				opts.PreviousKey = s
			case "collector":
				opts.Collector = s
			case "cookieDomain":
				opts.CookieDomain = s
			case "sourceMaps":
				opts.SourceMaps = SourceMapPolicy(s)
			}
		case "inject", "watchSessionless", "debug":
			b, ok := v.(bool)
			if !ok {
				return opts, wrong("bool")
			}
			switch k {
			case "inject":
				opts.NoInject = !b
			case "watchSessionless":
				opts.NoWatchSessionless = !b
			case "debug":
				opts.Debug = b
			}
		case "timeoutMs", "flushIntervalMs":
			d, skip := durationFromNode(k, v, false)
			if skip != "" {
				return opts, skip
			}
			if k == "timeoutMs" {
				opts.Timeout = d
			} else {
				opts.FlushInterval = d
			}
		case "ignore":
			list, ok := stringsFromNode(v)
			if !ok {
				return opts, wrong("[]string")
			}
			opts.Ignore = list
		case "block":
			switch x := v.(type) {
			case bool:
				if x {
					opts.Block = &Block{}
				}
			case map[string]any:
				b, skip := blockFromNode(table, x)
				if skip != "" {
					return opts, skip
				}
				opts.Block = b
			default:
				return opts, wrong("*Block")
			}
		case "collect":
			x, ok := v.(map[string]any)
			if !ok {
				return opts, wrong("Collect")
			}
			c, skip := collectFromNode(table, x)
			if skip != "" {
				return opts, skip
			}
			opts.Collect = c
		case "clientIp":
			c, skip := clientIPFromNode(v)
			if skip != "" {
				return opts, skip
			}
			opts.ClientIP = c
		default: // logger, fetch, onError, ignoreIf: functions and objects, never in the vectors
			return opts, fmt.Sprintf("%s can't be written in JSON", k)
		}
	}
	return opts, ""
}

func stringsFromNode(v any) ([]string, bool) {
	list, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := []string{}
	for _, x := range list {
		s, ok := x.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// intFromNode reads a whole number. Go's zero means the default, so a Node 0 is reguard.None
// where Go has that (none), and can't be written otherwise.
func intFromNode(name string, v any, none bool) (int, string) {
	f, ok := v.(float64)
	if !ok || f != float64(int(f)) {
		return 0, fmt.Sprintf("%s is %s in the vector: Go's compiler refuses it for an int", name, jsonOf(v))
	}
	if f == 0 {
		if none {
			return None, ""
		}
		return 0, fmt.Sprintf("%s is 0 in the vector: Go's zero value means the default, so it can't be written", name)
	}
	return int(f), ""
}

func durationFromNode(name string, v any, none bool) (time.Duration, string) {
	f, ok := v.(float64)
	if !ok {
		return 0, fmt.Sprintf("%s is %s in the vector: Go's compiler refuses it for a time.Duration", name, jsonOf(v))
	}
	if f == 0 {
		if none {
			return None, ""
		}
		return 0, fmt.Sprintf("%s is 0 in the vector: Go's zero value means the default, so it can't be written", name)
	}
	return time.Duration(f * float64(time.Millisecond)), ""
}

func blockFromNode(table *optionTable, in map[string]any) (*Block, string) {
	b := &Block{}
	for k, v := range in {
		name := "block." + k
		if _, ok := table.goPath(name); !ok {
			return nil, fmt.Sprintf("%q isn't an option: Block has no such field, so it can't compile", name)
		}
		wrong := func(goType string) string {
			return fmt.Sprintf("%s is %s in the vector: Go's compiler refuses it for a %s", name, jsonOf(v), goType)
		}
		switch k {
		case "labels":
			list, ok := stringsFromNode(v)
			if !ok {
				return nil, wrong("[]Label")
			}
			b.Labels = []Label{}
			for _, s := range list {
				b.Labels = append(b.Labels, Label(s))
			}
		case "status":
			n, skip := intFromNode(name, v, false)
			if skip != "" {
				return nil, skip
			}
			b.Status = n
		case "contact":
			s, ok := v.(string)
			if !ok {
				return nil, wrong("string")
			}
			b.Contact = s
		case "minStage":
			s, ok := v.(string)
			if !ok {
				return nil, wrong("Stage")
			}
			b.MinStage = Stage(s)
		case "dryRun":
			switch x := v.(type) {
			case bool:
				b.DryRun = x
			case []any:
				list, ok := stringsFromNode(x)
				if !ok {
					return nil, wrong("[]Reason")
				}
				b.DryRunReasons = []Reason{}
				for _, s := range list {
					b.DryRunReasons = append(b.DryRunReasons, Reason(s))
				}
			default:
				return nil, wrong("bool or []Reason")
			}
		case "allow", "require":
			list, ok := stringsFromNode(v)
			if !ok {
				return nil, wrong("[]string")
			}
			if k == "allow" {
				b.Allow = list
			} else {
				b.Require = list
			}
		case "requireMaxAgeMs", "requireGraceMs", "requireRefreshMs":
			d, skip := durationFromNode(name, v, k != "requireMaxAgeMs")
			if skip != "" {
				return nil, skip
			}
			switch k {
			case "requireMaxAgeMs":
				b.RequireMaxAge = d
			case "requireGraceMs":
				b.RequireGrace = d
			default:
				b.RequireRefresh = d
			}
		case "requireGraceRequests", "requireGracePages", "requireRefreshRequests":
			n, skip := intFromNode(name, v, true)
			if skip != "" {
				return nil, skip
			}
			switch k {
			case "requireGraceRequests":
				b.RequireGraceRequests = n
			case "requireGracePages":
				b.RequireGracePages = n
			default:
				b.RequireRefreshRequests = n
			}
		case "pace":
			switch x := v.(type) {
			case bool:
				b.NoPace = !x
			case map[string]any:
				p := &Pace{}
				for kind, rate := range x {
					rname := name + "." + kind
					if _, ok := table.goPath(rname); !ok {
						return nil, fmt.Sprintf("%q isn't an option: Pace has no such field, so it can't compile", rname)
					}
					r, ok := rate.(map[string]any)
					if !ok {
						return nil, fmt.Sprintf("%s is %s in the vector: Go's compiler refuses it for a PaceRate", rname, jsonOf(rate))
					}
					var pr PaceRate
					for field, fv := range r {
						fname := rname + "." + field
						switch field {
						case "burst":
							n, skip := intFromNode(fname, fv, false)
							if skip != "" {
								return nil, skip
							}
							pr.Burst = n
						case "perSecond":
							f, ok := fv.(float64)
							if !ok {
								return nil, fmt.Sprintf("%s is %s in the vector: Go's compiler refuses it for a float64", fname, jsonOf(fv))
							}
							if f == 0 {
								return nil, fname + " is 0 in the vector: Go's zero value means the default, so it can't be written"
							}
							pr.PerSecond = f
						default:
							return nil, fmt.Sprintf("%q isn't an option: PaceRate has no such field, so it can't compile", fname)
						}
					}
					switch kind {
					case "documents":
						p.Documents = pr
					case "api":
						p.API = pr
					case "notFound":
						p.NotFound = pr
					}
				}
				b.Pace = p
			default:
				return nil, wrong("*Pace")
			}
		default: // allowIf, respond, onBlock
			return nil, fmt.Sprintf("%s can't be written in JSON", name)
		}
	}
	return b, ""
}

func collectFromNode(table *optionTable, in map[string]any) (Collect, string) {
	var c Collect
	for k, v := range in {
		name := "collect." + k
		if _, ok := table.goPath(name); !ok {
			return c, fmt.Sprintf("%q isn't an option: Collect has no such field, so it can't compile", name)
		}
		wrong := func(goType string) string {
			return fmt.Sprintf("%s is %s in the vector: Go's compiler refuses it for a %s", name, jsonOf(v), goType)
		}
		switch k {
		case "pages", "addresses":
			s, ok := v.(string)
			if !ok {
				return c, wrong("string")
			}
			if k == "pages" {
				c.Pages = s
			} else {
				c.Addresses = s
			}
		case "behavior", "requests":
			b, ok := v.(bool)
			if !ok {
				return c, wrong("bool")
			}
			if k == "behavior" {
				c.NoBehavior = !b
			} else {
				c.NoRequests = !b
			}
		case "skip":
			list, ok := stringsFromNode(v)
			if !ok {
				return c, wrong("[]string")
			}
			c.Skip = list
		}
	}
	return c, ""
}

// clientIPFromNode: "auto", "socket", {header}, {hops} or {proxies} as a ClientIP. Any other
// string becomes a Mode (Go can hold it; New refuses it).
func clientIPFromNode(v any) (ClientIP, string) {
	switch x := v.(type) {
	case string:
		if x == "auto" {
			return ClientIP{}, ""
		}
		return ClientIP{Mode: ClientIPMode(x)}, ""
	case map[string]any:
		var c ClientIP
		for k, fv := range x {
			switch k {
			case "header":
				s, ok := fv.(string)
				if !ok {
					return c, "clientIp.header isn't a string in the vector: Go's compiler refuses it"
				}
				c.Header = s
				if len(x) == 1 {
					c.Mode = ClientIPHeader
				}
			case "hops":
				f, ok := fv.(float64)
				if !ok || f != float64(int(f)) {
					return c, "clientIp.hops isn't a whole number in the vector: Go's compiler refuses it"
				}
				c.Hops = int(f)
				if len(x) == 1 {
					c.Mode = ClientIPHops
				}
			case "proxies":
				list, ok := stringsFromNode(fv)
				if !ok {
					return c, "clientIp.proxies isn't a list of strings in the vector: Go's compiler refuses it"
				}
				c.Proxies = list
				if len(x) == 1 {
					c.Mode = ClientIPProxies
				}
			default:
				return c, fmt.Sprintf("clientIp.%s isn't a field of ClientIP, so it can't compile", k)
			}
		}
		return c, ""
	}
	return ClientIP{}, fmt.Sprintf("clientIp is %s in the vector: Go's compiler refuses it for a ClientIP", jsonOf(v))
}

// errorPath is the Go path for a Node option path in an error, through options.json. block.dryRun
// is two fields in Go: DryRun for true, DryRunReasons for a list.
func errorPath(t *testing.T, table *optionTable, node string, in map[string]any) string {
	t.Helper()
	goPath, ok := table.goPath(node)
	if !ok {
		t.Fatalf("options.json has no %q", node)
	}
	if node == "block.dryRun" {
		if _, list := in["block"].(map[string]any)["dryRun"].([]any); list {
			return "Block.DryRunReasons"
		}
		return "Block.DryRun"
	}
	return goPath
}

func TestConformanceOptions(t *testing.T) {
	v := loadVectors(t)
	table := loadOptionTable(t)
	t.Setenv("REGUARD_KEY", "") // validation comes before the key check: no key needed
	t.Run("configErrors", func(t *testing.T) {
		checked := 0
		for _, c := range v.ConfigErrors {
			if c.Error == nil {
				t.Fatalf("%s: a configErrors case without an error", jsonOf(c.Options))
			}
			opts, skip := fromNode(table, c.Options)
			if skip != "" {
				t.Logf("skip %s: %s", jsonOf(c.Options), skip)
				continue
			}
			checked++
			opts.Logger = quiet
			want := ConfigError{Option: errorPath(t, table, c.Error.Option, c.Options), Code: ConfigErrorCode(c.Error.Code)}
			if want.Code == "invalid_type" {
				// A Node value of the wrong type that Go can still hold (a ClientIPMode string that
				// isn't a mode) is a wrong value in Go: there are no type errors at run time.
				want.Code = CodeInvalidValue
			}
			rg, err := New(opts)
			var got *ConfigError
			if !errors.As(err, &got) || got.Option != want.Option || got.Code != want.Code {
				t.Errorf("%s: got %v (%#v), want %s %s", jsonOf(c.Options), err, rg, want.Option, want.Code)
				continue
			}
			func() {
				defer func() {
					if p, ok := recover().(*ConfigError); !ok || p.Option != want.Option {
						t.Errorf("%s: MustNew panicked with %v", jsonOf(c.Options), p)
					}
				}()
				MustNew(opts)
			}()
		}
		if checked == 0 {
			t.Error("no configErrors case could be checked")
		}
	})
	t.Run("configValid", func(t *testing.T) {
		for _, c := range v.ConfigValid {
			opts, skip := fromNode(table, c.Options)
			if skip != "" {
				t.Errorf("%s: %s", jsonOf(c.Options), skip)
				continue
			}
			cfg, err := checkOptions(opts)
			if err != nil {
				t.Errorf("%s: %v", jsonOf(c.Options), err)
				continue
			}
			got := map[string]any{"blocking": cfg.block != nil, "dryRun": []string{}, "minStage": nil, "status": nil, "contact": nil, "pace": nil, "cookieDomain": nil}
			if b := cfg.block; b != nil {
				dry := []string{}
				for r, on := range b.dryRun {
					if on {
						dry = append(dry, string(r))
					}
				}
				sort.Strings(dry)
				got["dryRun"], got["minStage"], got["status"] = dry, b.minStage, b.status
				if b.contact != "" {
					got["contact"] = b.contact
				}
				if p := b.pace; p != nil {
					rate := func(r PaceRate) map[string]any { return map[string]any{"burst": r.Burst, "perSecond": r.PerSecond} }
					got["pace"] = map[string]any{"documents": rate(p.Documents), "api": rate(p.API), "notFound": rate(p.NotFound)}
				}
			}
			if cfg.cookieDomain != "" {
				got["cookieDomain"] = cfg.cookieDomain
			}
			switch m := cfg.clientIP; m.mode {
			case ClientIPHeader:
				got["clientIp"] = map[string]any{"header": m.header}
			case ClientIPHops:
				got["clientIp"] = map[string]any{"hops": m.hops}
			case ClientIPProxies:
				got["clientIp"] = map[string]any{"proxies": m.raw}
			default:
				got["clientIp"] = string(m.mode)
			}
			if !reflect.DeepEqual(normalized(t, got), normalized(t, c.Out)) {
				t.Errorf("%s:\n got %s\nwant %s", jsonOf(c.Options), jsonOf(got), jsonOf(c.Out))
			}
		}
	})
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

// nodeOptions builds Options from a vector's Node options; every middleware vector can be written
// in Go.
func nodeOptions(t *testing.T, in map[string]any) Options {
	t.Helper()
	opts, skip := fromNode(loadOptionTable(t), in)
	if skip != "" {
		t.Fatalf("%s: %s", jsonOf(in), skip)
	}
	opts.Logger = quiet
	return opts
}

func TestConformanceMiddleware(t *testing.T) {
	v := loadVectors(t)
	m := v.Middleware

	t.Run("scriptTags", func(t *testing.T) {
		for _, c := range m.ScriptTags {
			opts := nodeOptions(t, c.Options)
			opts.Key, opts.Collector, opts.Collect.NoRequests = v.Key, "http://127.0.0.1:9", true
			rg := mustNew(t, opts)
			if got := string(rg.ScriptTag("")); got != c.Tag {
				t.Errorf("%v:\n got %s\nwant %s", c.Options, got, c.Tag)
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
		rg := mustNew(t, Options{Key: v.Key, Collector: "http://127.0.0.1:9", Collect: Collect{NoRequests: true}})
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
			if c.ContentLength == nil && cl != "" && cl != fmt.Sprint(len(body)) {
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
			rg := mustNew(t, Options{Key: v.Key, Collector: col.URL, Collect: Collect{Addresses: tc.collect.Addresses, NoRequests: true}})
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
			options map[string]any
			want    summaryVector
		}{
			{"masked", map[string]any{}, m.Summaries.Masked},
			{"hashed", map[string]any{"collect": map[string]any{"pages": "hashed"}}, m.Summaries.Hashed},
			{"off", map[string]any{"collect": map[string]any{"pages": "off", "addresses": "off"}}, m.Summaries.Off},
		} {
			col := newFakeCollector(t)
			tc.options["ignore"] = []any{"/healthz"}
			opts := nodeOptions(t, tc.options)
			opts.Key, opts.Collector, opts.FlushInterval = v.Key, col.URL, time.Hour
			rg := mustNew(t, opts)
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
			// A tool's request goes out at once, so the events can span batches: read them as one.
			type batchJSON struct {
				Site    string           `json:"site"`
				Collect any              `json:"collect"`
				Events  []map[string]any `json:"events"`
			}
			var got batchJSON
			for i, post := range posts {
				if post.Header.Get("Authorization") != tc.want.Authorization {
					t.Errorf("%s: authorization header differs", tc.name)
				}
				var batch batchJSON
				if err := json.Unmarshal([]byte(post.Body), &batch); err != nil {
					t.Fatal(err)
				}
				if i > 0 && (batch.Site != got.Site || !reflect.DeepEqual(batch.Collect, got.Collect)) {
					t.Errorf("%s: batch %d says %s %v, the first %s %v", tc.name, i, batch.Site, batch.Collect, got.Site, got.Collect)
				}
				got.Site, got.Collect = batch.Site, batch.Collect
				got.Events = append(got.Events, batch.Events...)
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

	t.Run("scenarios", func(t *testing.T) {
		for _, sc := range m.Scenarios {
			sc := sc
			t.Run(sc.Why, func(t *testing.T) {
				if sc.Peer != "127.0.0.1" {
					t.Fatalf("peer %q: httptest servers listen on 127.0.0.1", sc.Peer)
				}
				col := newFakeCollector(t)
				opts := nodeOptions(t, sc.Options)
				opts.Key, opts.Collector, opts.FlushInterval = v.Key, col.URL, time.Hour
				rg := mustNew(t, opts)
				step := 0
				srv := httptest.NewServer(rg.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					a := sc.Steps[step].App
					w.Header().Set("X-App", "ran")
					if d := DecisionFromRequest(r); d != nil {
						w.Header().Set("X-Decision", fmt.Sprintf("%s:%t", d.Reason, d.DryRun))
					}
					w.Header().Set("Content-Type", a.ContentType)
					w.WriteHeader(a.Status)
					_, _ = w.Write([]byte(a.Body))
				})))
				defer func() {
					srv.Close()
					_ = rg.Close(context.Background())
				}()
				for i, s := range sc.Steps {
					step = i
					method := s.Method
					if method == "" {
						method = "GET"
					}
					res := send(t, plainClient, srv.URL, method, s.Path, s.Headers)
					body, _ := io.ReadAll(res.Body)
					res.Body.Close()
					got := scenarioResult{Status: res.StatusCode, AppRan: res.Header.Get("X-App") == "ran"}
					if ra := res.Header.Values("Retry-After"); len(ra) > 0 {
						got.RetryAfter = &ra[0]
					}
					if strings.Contains(res.Header.Get("Content-Type"), "application/json") && len(res.Header.Values("X-App")) == 0 {
						var answer struct {
							Code *string `json:"code"`
						}
						if json.Unmarshal(body, &answer) == nil {
							got.Code = answer.Code
						}
					}
					if xd := res.Header.Get("X-Decision"); xd != "" {
						reason, dry, _ := strings.Cut(xd, ":")
						got.Decision = &struct {
							Reason string `json:"reason"`
							DryRun bool   `json:"dryRun"`
						}{reason, dry == "true"}
					}
					if want := sc.Expect[i]; !reflect.DeepEqual(normalized(t, got), normalized(t, want)) {
						t.Errorf("step %d (%s %s %v):\n got %s\nwant %s", i+1, method, s.Path, s.Headers, jsonOf(got), jsonOf(want))
					}
				}
			})
		}
	})
}
