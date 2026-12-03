package reguard

import (
	"context"
	"fmt"
	"log"
	"math"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Version of this SDK.
const Version = "0.1.0"

// DefaultCollector is where Reguard answers.
const DefaultCollector = "https://api.reguard.site"

// Options configure the middleware. The zero value is the recommended setup: it reads REGUARD_KEY
// and REGUARD_COLLECTOR from the environment.
type Options struct {
	// Key is your site key (`rgk.…`, from the dashboard). Default: $REGUARD_KEY.
	Key string
	// Collector is where Reguard answers. Default: $REGUARD_COLLECTOR or https://api.reguard.site.
	Collector string
	// NoInject stops adding the script tag to HTML pages.
	NoInject bool
	// Block answers flagged visitors for you. Nil (default): you decide, with FromRequest.
	Block *Block
	// NoForward stops request summaries (the same as Collect.NoRequests).
	NoForward bool
	// SourceMaps: "deny" answers 404 to *.map and drops SourceMap headers, so your original source
	// never leaves your server (requests for maps are still reported); "allow" serves them. Default
	// "deny" when Block is set, else "allow".
	SourceMaps string
	// Ignore lists paths never summarized (e.g. health checks).
	Ignore func(path string) bool
	// Collect chooses what Reguard receives.
	Collect Collect
	// NoWatchSessionless stops summaries of cookieless requests worth watching (scanners,
	// crawlers, site copiers, scripts, scanner paths, source maps, not-found answers).
	NoWatchSessionless bool
	// OnError hears about failures (Reguard unreachable, refused summaries). Default: ignored.
	OnError func(error)
	// FlushInterval is how often queued summaries are sent. Default 2s.
	FlushInterval time.Duration
	// HTTPClient talks to Reguard. Default: a client of its own.
	HTTPClient *http.Client
}

// Block decides who gets answered for you. The zero value blocks a visitor with any claim with
// 429 and slows down clients that go faster than a person.
type Block struct {
	// Labels narrows blocking to claims with these labels (none: any label).
	Labels []string
	// Status answers blocked requests (default 429).
	Status int
	// MinStage is the least stage that blocks: "candidate" (default, includes claims not yet
	// validated to a precision floor), "alert" or "enforce".
	MinStage string
	// Require lists routes that need a live Reguard script, e.g. []string{"/api/*"}: a request there
	// without a fresh verdict (script blocked, cookies dropped, a lifted or stale verdict, a client
	// that never ran the page) is answered like a flagged one. A page's own first calls can come
	// before its script reports, so each tagged page a visitor is served opens a short grace. Leave
	// out routes your integrations call with API keys.
	Require []string
	// RequireMaxAge is how old a verdict may be on Require routes (default 60s).
	RequireMaxAge time.Duration
	// RequireGrace is the grace after each tagged page (default 15s); RequireGraceRequests the calls
	// allowed in it (default 30; negative: none).
	RequireGrace         time.Duration
	RequireGraceRequests int
	// RequireGracePages is how many pages in a row a visitor may load without its script ever
	// reporting before pages stop opening a grace (default 3; negative: none).
	RequireGracePages int
	// A verified verdict that aged past RequireMaxAge (an open page back from idle) still gets
	// RequireRefreshRequests calls (default 30; negative: none) within RequireRefresh (default 10s),
	// once per verdict.
	RequireRefresh         time.Duration
	RequireRefreshRequests int
	// Pace sets the limits for clients faster than a person (nil: the defaults). Over a limit, a
	// request gets 429 with a short Retry-After and Reguard hears about it at once.
	Pace *Pace
	// NoPace turns pace limits off.
	NoPace bool
}

// Pace limits, each a burst then a steady rate. A zero PaceRate means its default.
type Pace struct {
	// Documents: pages from clients that don't present as a browser, per address (default 30, then
	// 1 a second). Browsers send Sec-Fetch headers and are never paced by address.
	Documents PaceRate
	// API: calls on Require routes, per page session (default 60, then 5 a second).
	API PaceRate
	// NotFound: not-found answers to clients that don't present as a browser, per address (default
	// 20, then 1 every 2 seconds); past it, the address cools down.
	NotFound PaceRate
}

// PaceRate is a burst, then a steady rate per second.
type PaceRate struct {
	Burst     float64
	PerSecond float64
}

var defaultPace = Pace{
	Documents: PaceRate{Burst: 30, PerSecond: 1},
	API:       PaceRate{Burst: 60, PerSecond: 5},
	NotFound:  PaceRate{Burst: 20, PerSecond: 0.5},
}

type blockConfig struct {
	labels          []string
	status          int
	minStage        string
	require         []string
	maxAgeMs        float64
	graceMs         float64
	graceRequests   int
	gracePages      int
	refreshRequests int
	refreshMs       float64
	pace            *Pace
}

func orInt(v, def int) int {
	switch {
	case v == 0:
		return def
	case v < 0:
		return 0
	}
	return v
}

func orMs(d, def time.Duration) float64 {
	switch {
	case d == 0:
		return float64(def.Milliseconds())
	case d < 0:
		return 0
	}
	return float64(d) / float64(time.Millisecond)
}

func newBlockConfig(b *Block) *blockConfig {
	if b == nil {
		return nil
	}
	c := &blockConfig{
		labels:          b.Labels,
		status:          b.Status,
		minStage:        b.MinStage,
		maxAgeMs:        orMs(b.RequireMaxAge, 60*time.Second),
		graceMs:         orMs(b.RequireGrace, 15*time.Second),
		graceRequests:   orInt(b.RequireGraceRequests, 30),
		gracePages:      orInt(b.RequireGracePages, 3),
		refreshRequests: orInt(b.RequireRefreshRequests, 30),
		refreshMs:       orMs(b.RequireRefresh, 10*time.Second),
	}
	if c.status == 0 {
		c.status = http.StatusTooManyRequests
	}
	if c.minStage == "" {
		c.minStage = "candidate"
	}
	if len(b.Require) > 0 {
		c.require = b.Require
	}
	if !b.NoPace {
		p := defaultPace
		if b.Pace != nil {
			if b.Pace.Documents != (PaceRate{}) {
				p.Documents = b.Pace.Documents
			}
			if b.Pace.API != (PaceRate{}) {
				p.API = b.Pace.API
			}
			if b.Pace.NotFound != (PaceRate{}) {
				p.NotFound = b.Pace.NotFound
			}
		}
		c.pace = &p
	}
	return c
}

// freshSeconds is how often (seconds) the tag asks the page to refresh its verdict on Require
// sites: half the allowed age.
func freshSeconds(c *blockConfig) int {
	if c == nil || c.require == nil {
		return 0
	}
	s := int(math.Floor(c.maxAgeMs / 2000))
	if s < 5 {
		s = 5
	}
	return s
}

// Reguard is the middleware. Create it with New; it is safe for concurrent use.
type Reguard struct {
	site      string
	key       string
	secret    string
	siteTag   string
	collector string // base URL, no trailing slash, no /_s
	client    *http.Client
	onError   func(error)

	collect          collectSettings
	skipped          func(string) bool
	forward          bool
	ignore           func(string) bool
	watchSessionless bool
	inject           bool
	tag              []byte
	block            *blockConfig
	required         func(string) bool
	denyMaps         bool
	flushInterval    time.Duration

	mu           sync.Mutex
	grace        map[string]*graceEntry
	refresh      map[string]*refreshEntry
	cooling      map[string]float64
	paceDocs     *allowance
	paceAPI      *allowance
	paceMisses   *allowance
	pushed       map[string]pushedEntry
	queue        []serverEvent
	refusedUntil int64

	flushMu  sync.Mutex
	kick     chan struct{}
	stop     chan struct{}
	done     chan struct{}
	stopOnce sync.Once
}

type graceEntry struct {
	at    float64
	left  int
	pages int
}

type refreshEntry struct {
	until float64
	left  int
}

type pushedEntry struct {
	claims []Claim
	until  int64
}

var passthroughOnce sync.Once

// New creates the middleware. With no usable key it passes every request through untouched (and
// logs that once), so local development keeps working.
func New(opts Options) *Reguard {
	key := opts.Key
	if key == "" {
		key = os.Getenv("REGUARD_KEY")
	}
	key = strings.TrimSpace(key)
	parsed := parseSiteKey(key)
	if parsed == nil || parsed.Site == "" {
		passthroughOnce.Do(func() {
			if parsed != nil {
				log.Print("[reguard] this key has no site id (keys from before v0.4). Use the rgk.… key from your dashboard. Passing requests through.")
			} else {
				log.Print("[reguard] REGUARD_KEY is not set. Passing requests through.")
			}
		})
		return &Reguard{}
	}
	collector := opts.Collector
	if collector == "" {
		collector = os.Getenv("REGUARD_COLLECTOR")
	}
	if collector == "" {
		collector = DefaultCollector
	}
	collector = strings.TrimSuffix(strings.TrimRight(collector, "/"), "/_s")

	rg := &Reguard{
		site:             parsed.Site,
		key:              key,
		secret:           parsed.Secret,
		siteTag:          parsed.Site + "." + b64url(mac(parsed.Secret, "prefix:"+parsed.Site))[:16],
		collector:        collector,
		onError:          opts.OnError,
		collect:          resolveCollectValue(opts.Collect.value(), warnOnce),
		ignore:           opts.Ignore,
		watchSessionless: !opts.NoWatchSessionless,
		inject:           !opts.NoInject,
		block:            newBlockConfig(opts.Block),
		flushInterval:    opts.FlushInterval,
		grace:            map[string]*graceEntry{},
		refresh:          map[string]*refreshEntry{},
		cooling:          map[string]float64{},
		pushed:           map[string]pushedEntry{},
	}
	if rg.onError == nil {
		rg.onError = func(error) {}
	}
	if rg.flushInterval <= 0 {
		rg.flushInterval = 2 * time.Second
	}
	rg.client = proxyClient(opts.HTTPClient)
	rg.skipped = skipMatcher(rg.collect.Skip)
	rg.forward = !opts.NoForward && rg.collect.Requests
	rg.tag = []byte(scriptTag(rg.site, rg.collect, freshSeconds(rg.block)))
	if rg.block != nil && rg.block.require != nil {
		rg.required = skipMatcher(rg.block.require)
	}
	maps := opts.SourceMaps
	if maps == "" {
		maps = "allow"
		if rg.block != nil {
			maps = "deny"
		}
	}
	rg.denyMaps = maps == "deny"
	if p := rgPace(rg); p != nil {
		rate := func(r PaceRate) *allowance { return newAllowance(r.Burst, r.PerSecond/1000, 50_000) }
		rg.paceDocs, rg.paceAPI, rg.paceMisses = rate(p.Documents), rate(p.API), rate(p.NotFound)
	}
	if rg.forward {
		rg.kick = make(chan struct{}, 1)
		rg.stop = make(chan struct{})
		rg.done = make(chan struct{})
		go rg.loop()
	}
	return rg
}

func rgPace(rg *Reguard) *Pace {
	if rg.block == nil {
		return nil
	}
	return rg.block.pace
}

// proxyClient never follows redirects: the browser should see them.
func proxyClient(c *http.Client) *http.Client {
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if c != nil {
		cp := *c
		cp.CheckRedirect = noRedirect
		return &cp
	}
	return &http.Client{CheckRedirect: noRedirect}
}

// Site is the site id read from the key ("" when no key is configured).
func (rg *Reguard) Site() string {
	if rg == nil {
		return ""
	}
	return rg.site
}

// Handler wraps next: Reguard's paths are served, pages get the tag, verdicts are verified onto
// the request context, flagged visitors are answered (with Block) and requests are summarized.
func (rg *Reguard) Handler(next http.Handler) http.Handler {
	if rg == nil || rg.site == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { rg.serve(w, r, next) })
}

// Middleware is Handler as a func(http.Handler) http.Handler, for routers' Use (chi, gorilla/mux).
func (rg *Reguard) Middleware(next http.Handler) http.Handler { return rg.Handler(next) }

func nowMs() int64 { return time.Now().UnixMilli() }

// requestTarget is the path and query as the client sent them (like Node's req.originalUrl).
func requestTarget(r *http.Request) string {
	if u := r.RequestURI; strings.HasPrefix(u, "/") {
		return u
	}
	return r.URL.RequestURI()
}

func isReguardPath(path string) bool { return path == "/_s" || strings.HasPrefix(path, "/_s/") }

// header returns a request header's values joined with ", ", and whether it was sent at all.
func header(r *http.Request, name string) (string, bool) {
	vals, ok := r.Header[textproto.CanonicalMIMEHeaderKey(name)]
	if !ok {
		return "", false
	}
	return strings.Join(vals, ", "), true
}

func headerValue(r *http.Request, name string) string {
	v, _ := header(r, name)
	return v
}

func cookieHeader(r *http.Request) string { return strings.Join(r.Header.Values("Cookie"), "; ") }

// addressOf is the visitor's address as your server sees it: the first X-Forwarded-For entry,
// else the connection's peer.
func addressOf(r *http.Request) string {
	if xff, ok := header(r, "x-forwarded-for"); ok {
		if first := strings.TrimSpace(strings.SplitN(xff, ",", 2)[0]); first != "" {
			return first
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// visitorHash is a keyed hash of the visitor's address (never the address itself).
func visitorHash(secret, address string) string {
	return b64url(mac(secret, "visitor:"+address))[:22]
}

// visitorHeader is x-reguard-visitor: the visitor's keyed hash ("-" when the site keeps addresses
// to itself), signed with the site's key so nothing else can stand in for it.
func visitorHeader(secret, address, addresses string) string {
	value := "-"
	if addresses != "off" && address != "" {
		value = visitorHash(secret, address)
	}
	return value + "." + b64url(mac(secret, "visitor-header:"+value))[:16]
}

func (rg *Reguard) hash16(s string) string { return b64url(mac(rg.secret, s))[:16] }

var siteCharsRe = regexp.MustCompile(`[^\w.-]`)

// scriptTag is the tag added to pages: the site, data choices that differ from the defaults and,
// with Require, how often (seconds) the page must refresh its verdict while it calls your API.
func scriptTag(site string, c collectSettings, fresh int) string {
	var b strings.Builder
	b.WriteString(`<script async src="/_s/sdk.js" data-site="`)
	b.WriteString(siteCharsRe.ReplaceAllString(site, ""))
	b.WriteString(`"`)
	attrs := collectAttributes(c)
	if fresh > 0 {
		attrs = append(attrs, attr{"data-fresh", strconv.Itoa(fresh)})
	}
	for _, a := range attrs {
		fmt.Fprintf(&b, ` %s="%s"`, a.name, escapeAttr(a.value))
	}
	b.WriteString(`></script>`)
	return b.String()
}

func escapeAttr(v string) string {
	return strings.NewReplacer("&", "&amp;", `"`, "&quot;", "<", "&lt;", ">", "&gt;").Replace(v)
}

// wantsPage: a page load gets the short HTML page; anything else gets JSON.
func wantsPage(r *http.Request) bool {
	if headerValue(r, "sec-fetch-dest") == "document" {
		return true
	}
	return strings.Contains(asciiLower(headerValue(r, "accept")), "text/html")
}

// secureRequest: whether the browser reached this site securely (HTTPS or loopback); nil when
// nothing says.
func secureRequest(r *http.Request) *bool {
	t, f := true, false
	proto := ""
	if p, ok := header(r, "x-forwarded-proto"); ok {
		proto = strings.ToLower(strings.TrimSpace(strings.SplitN(p, ",", 2)[0]))
	}
	if proto == "https" || r.TLS != nil {
		return &t
	}
	host := strings.ToLower(r.Host)
	if i := strings.LastIndexByte(host, ':'); i >= 0 && isDigits(host[i+1:]) {
		host = host[:i]
	}
	if host == "localhost" || host == "127.0.0.1" || host == "[::1]" || strings.HasSuffix(host, ".localhost") {
		return &t
	}
	if proto == "http" {
		return &f
	}
	return nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

const (
	blockRetryAfter = "120"
	paceRetryAfter  = "2"
	blockHTML       = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Please slow down</title></head>` +
		"<body><h1>Please slow down</h1><p>This browser looks like it is being driven by an automated tool. Try again in a few minutes.</p></body></html>"
	blockJSON = `{"error":"Too many automated requests from this browser. Try again in a few minutes."}`
	paceText  = "Too many requests. Slow down and try again in a moment."
	paceJSON  = `{"error":"Too many requests. Slow down and try again in a moment."}`
)

// serve is the middleware's request path, in the same order as the Node SDK's reguard().
func (rg *Reguard) serve(w http.ResponseWriter, r *http.Request, next http.Handler) {
	target := requestTarget(r)
	path := pathOf(target)
	if isReguardPath(path) {
		rg.proxy(w, r, target)
		return
	}
	rw, r2, handled := rg.before(w, r, target, path)
	if rw == nil {
		next.ServeHTTP(w, r) // our own code failed: serve the request untouched
		return
	}
	if !handled {
		next.ServeHTTP(rw, r2)
	}
	rg.after(rw)
}

// before runs everything that happens ahead of your handler. handled: the response was answered
// here (source map, pace, block). A nil writer means something of ours failed.
func (rg *Reguard) before(w http.ResponseWriter, r *http.Request, target, path string) (rw *responseWriter, out *http.Request, handled bool) {
	defer func() {
		if p := recover(); p != nil {
			rg.onError(fmt.Errorf("reguard: %v", p))
			if rw != nil && rw.wroteHeader {
				out, handled = r, true // a response was already started: let it finish
				return
			}
			rw, out, handled = nil, r, false
		}
	}()
	rw = &responseWriter{w: w, rg: rg, req: r, target: target, started: nowMs()}
	rw.track = rg.forward && !strings.HasPrefix(path, "/_s/") && !rg.skipped(path) && (rg.ignore == nil || !rg.ignore(path))
	if rw.track {
		rw.captureBody()
	}
	if rg.denyMaps {
		if strings.HasSuffix(asciiLower(path), ".map") {
			rw.Header().Set("Cache-Control", "no-store")
			rw.WriteHeader(http.StatusNotFound)
			return rw, r, true
		}
		rw.stripMaps = true
	}
	if kind := rg.paceOf(rw, r, path); kind != "" {
		rw.pace = kind
		rw.answer(http.StatusTooManyRequests, paceRetryAfter, wantsPage(r), "text/plain; charset=utf-8", paceText, paceJSON)
		return rw, r, true
	}
	// Pages the site keeps out of Reguard get no tag (and no summaries). Blocking still applies there.
	rw.injectWanted = rg.inject && !rg.skipped(path)
	v := rg.readVerdict(cookieHeader(r))
	r = r.WithContext(context.WithValue(r.Context(), contextKey{}, v))
	rw.req = r
	if b := rg.block; b != nil {
		if rg.denied(rw, r, path, v) {
			rw.injectWanted = false
			rw.answer(b.status, blockRetryAfter, wantsPage(r), "text/html; charset=utf-8", blockHTML, blockJSON)
			return rw, r, true
		}
	}
	return rw, r, false
}

// denied applies Block: flagged verdicts, the collector's pushed flags, and Require's fresh-verdict
// rule with its grace and refresh allowances. It also arms the grace a served page opens.
func (rg *Reguard) denied(rw *responseWriter, r *http.Request, path string, v *Verdict) bool {
	b := rg.block
	deny := v.Flagged(b.labels, b.minStage) || rg.pushedFor(r, v != nil).Flagged(b.labels, b.minStage)
	now := float64(nowMs())
	fresh := v != nil && now-(float64(v.Exp)-verdictTTL) <= b.maxAgeMs
	if rg.required == nil {
		return deny
	}
	visitor := rg.visitorOf(r)
	rg.mu.Lock()
	if fresh {
		if g := rg.grace[visitor]; g != nil && visitor != "" {
			g.pages = 0 // the script is alive on this visitor's pages
		}
	}
	if !deny && rg.required(path) && !fresh {
		// A verified verdict that has aged (an open page back from idle; its script refreshes as the
		// page calls): a few calls, once per verdict. A lifted cookie gets these once.
		var re *refreshEntry
		if v != nil {
			k := v.Sid + ":" + strconv.FormatInt(v.Exp, 10)
			re = rg.refresh[k]
			if re == nil {
				re = &refreshEntry{until: now + b.refreshMs, left: b.refreshRequests}
				rg.refresh[k] = re
				if len(rg.refresh) > 50_000 {
					for key, x := range rg.refresh {
						if x.until < now {
							delete(rg.refresh, key)
						}
					}
				}
			}
		}
		if re != nil && now <= re.until && re.left > 0 {
			re.left--
		} else {
			var g *graceEntry
			if visitor != "" {
				g = rg.grace[visitor]
			}
			if g != nil && now-g.at <= b.graceMs && g.left > 0 {
				g.left--
			} else {
				deny = true
			}
		}
	}
	rg.mu.Unlock()
	if deny {
		return true
	}
	if !rg.required(path) && r.Method != http.MethodHead && wantsPage(r) && visitor != "" {
		// Only a page actually served (an HTML answer, which carries the tag) opens a grace and counts
		// as a page: a redirect loads no script, so it does neither.
		rw.onHeaders = func(status int, contentType string) {
			if !htmlTypeRe.MatchString(asciiLower(contentType)) || (status >= 300 && status < 400) || status == http.StatusNoContent {
				return
			}
			at := float64(nowMs())
			rg.mu.Lock()
			defer rg.mu.Unlock()
			g := rg.grace[visitor]
			if g == nil {
				g = &graceEntry{}
				rg.grace[visitor] = g
			}
			if fresh {
				g.pages = 0
			} else {
				g.pages++
			}
			g.at = at
			g.left = 0
			if g.pages <= b.gracePages {
				g.left = b.graceRequests
			}
			if len(rg.grace) > 50_000 {
				for key, x := range rg.grace {
					if at-x.at > 10*60_000 {
						delete(rg.grace, key)
					}
				}
			}
		}
	}
	return false
}

func (rg *Reguard) visitorOf(r *http.Request) string {
	if rg.collect.Addresses == "off" {
		return ""
	}
	return visitorHash(rg.secret, addressOf(r))
}

// paceOf reports whether this request is over pace (and which limit), counting it if not.
func (rg *Reguard) paceOf(rw *responseWriter, r *http.Request, path string) string {
	p := rgPace(rg)
	if p == nil {
		return ""
	}
	now := float64(nowMs())
	// Browsers send Sec-Fetch-* on everything: they are never paced by address, so people behind one
	// office or carrier address are never slowed.
	_, browser := header(r, "sec-fetch-dest")
	var tool *toolMatch
	if !browser {
		tool = toolOf(headerValue(r, "user-agent"))
	}
	if !browser && !(tool != nil && benignFamilies[tool.Family]) {
		key := "v:" + visitorHash(rg.secret, addressOf(r))
		rw.afterFinish = append(rw.afterFinish, func(status int) {
			if status != 404 && status != 405 && status != 410 {
				return
			}
			at := float64(nowMs())
			rg.mu.Lock()
			defer rg.mu.Unlock()
			if !rg.paceMisses.take(key, at) {
				rg.cooling[key] = at + 1000/p.NotFound.PerSecond
				if len(rg.cooling) > 50_000 {
					for k, until := range rg.cooling {
						if until < at {
							delete(rg.cooling, k)
						}
					}
				}
			}
		})
		rg.mu.Lock()
		cooling := rg.cooling[key] > now
		docOver := !cooling && (r.Method == http.MethodGet || r.Method == http.MethodHead) && requestKind(path, false) == "document" &&
			!isSpeculative(func(n string) (string, bool) { return header(r, n) }) && !rg.paceDocs.take(key, now)
		rg.mu.Unlock()
		if cooling {
			return "notfound"
		}
		if docOver {
			return "document"
		}
	}
	if rg.required != nil && rg.required(path) {
		k := ""
		if sid, _ := cookieValue(cookieHeader(r), sessionCookie); sid != "" {
			k = "s:" + sid
		} else {
			k = "v:" + visitorHash(rg.secret, addressOf(r))
		}
		rg.mu.Lock()
		ok := rg.paceAPI.take(k, now)
		rg.mu.Unlock()
		if !ok {
			return "api"
		}
	}
	return ""
}

// readVerdict verifies the visitor's verdict from the Cookie header; nil when absent, forged,
// expired or another session's.
func (rg *Reguard) readVerdict(cookies string) *Verdict {
	token, _ := cookieValue(cookies, verdictCookie)
	if token == "" {
		return nil
	}
	sid, hasSid := cookieValue(cookies, sessionCookie)
	return verifyVerdict(rg.secret, token, rg.site, sid, hasSid, nowMs())
}

// pushedFor is what the collector last said about this request's session or visitor; nil when
// nothing is flagged. Visitor flags are keyed by the address, which offices and carriers share:
// they only apply to requests without a verified verdict, never to a person's live session.
func (rg *Reguard) pushedFor(r *http.Request, verified bool) *Verdict {
	rg.mu.Lock()
	empty := len(rg.pushed) == 0
	rg.mu.Unlock()
	if empty {
		return nil
	}
	sid, _ := cookieValue(cookieHeader(r), sessionCookie)
	address := ""
	if rg.collect.Addresses != "off" && !verified {
		address = addressOf(r)
	}
	keys := []string{}
	if sid != "" {
		keys = append(keys, "s:"+sid)
	}
	if address != "" {
		keys = append(keys, "v:"+visitorHash(rg.secret, address))
	}
	now := nowMs()
	var claims []Claim
	rg.mu.Lock()
	for _, k := range keys {
		if e, ok := rg.pushed[k]; ok && e.until > now {
			claims = append(claims, e.claims...)
		}
	}
	rg.mu.Unlock()
	if len(claims) == 0 {
		return nil
	}
	return pushedVerdict(sid, rg.site, claims)
}

// after runs once your handler has returned: the rest of the page goes out, then the summary.
func (rg *Reguard) after(rw *responseWriter) {
	defer func() {
		if p := recover(); p != nil {
			rg.onError(fmt.Errorf("reguard: %v", p))
		}
	}()
	if rw.hijacked {
		return
	}
	if !rw.wroteHeader {
		rw.WriteHeader(http.StatusOK) // what net/http does for a handler that wrote nothing
	}
	rw.finish()
	for _, f := range rw.afterFinish {
		f(rw.status)
	}
	if rw.track {
		rg.record(rw)
	}
}
