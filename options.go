package reguard

import (
	"log/slog"
	"net/http"
	"time"
)

// Options configure the middleware. The zero value is the recommended setup: it reads
// REGUARD_KEY (and REGUARD_KEY_PREVIOUS, REGUARD_COLLECTOR, REGUARD_DEBUG) from the environment.
// New checks every option and returns a *ConfigError for one it can't use.
type Options struct {
	// Key is your site key (rgk.…, from the dashboard). Default: $REGUARD_KEY.
	Key string
	// PreviousKey is the key you rotated away from, while visitors still hold verdicts signed with
	// it (up to 10 minutes). It must be for the same site. Default: $REGUARD_KEY_PREVIOUS.
	PreviousKey string
	// Collector is where Reguard answers. Default: $REGUARD_COLLECTOR or https://api.reguard.site.
	Collector string
	// NoInject stops adding the script tag to HTML pages (add it yourself with ScriptTag).
	NoInject bool
	// Block answers flagged visitors for you. Nil (default): you decide, with FromRequest.
	Block *Block
	// SourceMaps: SourceMapsDeny answers 404 to *.map and drops SourceMap headers, so your
	// original source never leaves your server (requests for maps are still reported);
	// SourceMapsAllow serves them. Default: deny while Block enforces anything, else allow.
	SourceMaps SourceMapPolicy
	// Ignore lists paths never summarized, e.g. []string{"/healthz"} (matched ignoring case).
	Ignore []string
	// IgnoreIf decides per request that it is never summarized.
	IgnoreIf func(*http.Request) bool
	// Collect chooses what Reguard receives.
	Collect Collect
	// NoWatchSessionless stops summaries of cookieless requests worth watching (scanners,
	// crawlers, site copiers, scripts, scanner paths, source maps, not-found answers).
	NoWatchSessionless bool
	// ClientIP says how to find the visitor's address behind your proxies (default ClientIPAuto).
	ClientIP ClientIP
	// CookieDomain is a parent domain (e.g. "example.com") for Reguard's cookies, so a verdict
	// earned on www.example.com reaches api.example.com (send credentials with those calls).
	CookieDomain string
	// Debug logs the resolved setup at startup and each decision. Default: $REGUARD_DEBUG=1.
	Debug bool
	// Logger is where Reguard logs: changes in its connection to Reguard, never a line per request.
	// Default: slog.Default(). A logger with a discard handler silences it.
	Logger *slog.Logger
	// Timeout limits each call to Reguard (summaries, /_s/*, Visitor, Events): 100ms to 2m, default
	// 10s.
	Timeout time.Duration
	// HTTPClient talks to Reguard (summaries, /_s/*, Visitor, Events). It is copied without its Jar,
	// and never follows redirects (the browser should see them). Default: a client of its own.
	HTTPClient *http.Client
	// OnError hears about failures (Reguard unreachable, refused summaries). Default: ignored.
	OnError func(error)
	// FlushInterval is how often queued summaries are sent: 10ms to 1h, default 2s.
	FlushInterval time.Duration
}

// None is an explicit zero for the Block options whose zero value means "the default":
// RequireGrace, RequireGraceRequests, RequireGracePages, RequireRefresh and
// RequireRefreshRequests.
const None = -1

// SourceMapPolicy is what happens to requests for source maps (*.map).
type SourceMapPolicy string

// The source map policies.
const (
	SourceMapsDeny  SourceMapPolicy = "deny"
	SourceMapsAllow SourceMapPolicy = "allow"
)

// Block decides who gets answered for you. The zero value blocks a visitor with any claim with 403
// and slows down clients that go faster than a person (429).
type Block struct {
	// Labels narrows blocking to claims with these labels (nil: any label; an empty list is an
	// error).
	Labels []Label
	// Status answers flagged visitors, 400 to 599 (default 403). Pace and Require answers are
	// always 429.
	Status int
	// Contact is where a person blocked by mistake can reach your team: an email address or an
	// http(s) link, at most 300 characters ("": none). The default block page (DefaultBlockResponse)
	// offers it next to the visitor's reference.
	Contact string
	// MinStage is the least stage that blocks (default StageCandidate: rules still on trial count
	// too).
	MinStage Stage
	// DryRun decides, reports and calls OnBlock, but never answers for the app: the decision is on
	// the request (DecisionFromRequest) and in the dashboard as "would have blocked".
	DryRun bool
	// DryRunReasons is DryRun for some reasons only, to roll out one at a time (e.g. Require and
	// pace first). Set DryRun or DryRunReasons, not both.
	DryRunReasons []Reason
	// Allow lists paths never blocked, paced or required, e.g. webhooks and health checks
	// ([]string{"/webhooks/*"}). A request is exempt only when its raw and decoded paths both match
	// exactly, case included.
	Allow []string
	// AllowIf exempts requests decided per request (after Allow), e.g. calls carrying an internal
	// token.
	AllowIf func(*http.Request) bool
	// Respond answers a blocked request yourself (a page in your design, JSON your API clients
	// expect). If it panics or doesn't answer, Reguard sends DefaultBlockResponse.
	Respond func(w http.ResponseWriter, r *http.Request, d *Decision)
	// OnBlock is called for every block, and in a dry run for every block that would have happened.
	OnBlock func(d *Decision, r *http.Request)
	// Require lists routes that need a live Reguard page, e.g. []string{"/api/*"}: a request there
	// without a fresh verdict (script blocked, cookies dropped, a lifted or stale verdict, a client
	// that never ran the page) is refused with 429. A page's own first calls can come before its
	// script reports, so each tagged page a visitor is served opens a short grace. Leave out routes
	// your integrations call with API keys. CORS preflights are never judged, and while Reguard
	// can't take your summaries these routes stay open. Paths match ignoring case, in their raw and
	// decoded forms (a backslash read as "/").
	Require []string
	// RequireMaxAge is how old a verdict may be on Require routes: 1s to 10m, default 60s. The tag
	// asks pages to refresh their verdict every half of it while they call your API, but never
	// more often than every 5 seconds.
	RequireMaxAge time.Duration
	// RequireGrace is the grace after each tagged page (up to 10m, default 15s; None: none), and
	// RequireGraceRequests the calls allowed in it (up to 100000, default 30; None: none).
	RequireGrace         time.Duration
	RequireGraceRequests int
	// RequireGracePages is how many pages in a row a visitor may load without its script ever
	// reporting before pages stop opening a grace (up to 1000, default 3; None: none).
	RequireGracePages int
	// A verified verdict that aged past RequireMaxAge (an open page back from idle) still gets
	// RequireRefreshRequests calls (up to 100000, default 30; None: none) within RequireRefresh
	// (up to 10m, default 10s; None: none), once per verdict.
	RequireRefresh         time.Duration
	RequireRefreshRequests int
	// Pace sets the limits for clients faster than a person (nil: the defaults). Over a limit, a
	// request gets 429 with a short Retry-After and Reguard hears about it at once.
	Pace *Pace
	// NoPace turns pace limits off.
	NoPace bool
}

// Pace limits, each a burst then a steady rate. Zero fields take their defaults, field by field.
type Pace struct {
	// Documents: pages served as HTML to clients that don't present as a browser, per visitor
	// address (an IPv6 address by its /64; default 30, then 1 a second). A person's browser (a
	// browser's user agent with Accept-Language and fetch metadata that agree with it) is never
	// paced by address; one added header doesn't make a browser. JSON and other answers never
	// count.
	Documents PaceRate
	// API: calls on Require routes, per page session (default 60, then 5 a second).
	API PaceRate
	// NotFound: not-found answers to clients that don't present as a browser, per address (an IPv6
	// address by its /64; default 20, then 1 every 2 seconds); past it, the address cools down.
	NotFound PaceRate
}

// PaceRate is a burst (1 to 100000), then a steady rate per second (0.001 to 10000).
type PaceRate struct {
	Burst     int
	PerSecond float64
}

var defaultPace = Pace{
	Documents: PaceRate{Burst: 30, PerSecond: 1},
	API:       PaceRate{Burst: 60, PerSecond: 5},
	NotFound:  PaceRate{Burst: 20, PerSecond: 0.5},
}

// Collect chooses what Reguard receives, from your server and from the browser (the script tag
// carries the same choices). The zero value is the default.
type Collect struct {
	// Pages: "masked" (default) sends page and API addresses with ids, emails and long tokens
	// replaced; "hashed" sends only a keyed hash of each address and the kind of request; "off"
	// only the kind of request.
	Pages string
	// Addresses: "hashed" (default) sends the visitor's address only as a keyed hash; "off" sends
	// nothing about it.
	Addresses string
	// NoBehavior stops click, key, scroll and pointer timings from the browser.
	NoBehavior bool
	// NoRequests stops request summaries from your server.
	NoRequests bool
	// Skip lists pages Reguard never runs on or reports, e.g. "/account/*" (which also covers
	// "/account"), matched ignoring case. `*` matches anything.
	Skip []string
}
