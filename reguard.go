package reguard

import (
	"crypto/sha256"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/textproto"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"reguard.site/reguard/internal/sign"
)

// Version of this SDK.
const Version = "0.12.0"

// DefaultCollector is where Reguard answers.
const DefaultCollector = "https://api.reguard.site"

// Reguard is the middleware. Create it with New; it is safe for concurrent use.
type Reguard struct {
	enabled bool
	log     *logger
	// since: when New made it, for Status without a key (with one, the health's own).
	since time.Time

	site      string
	key       string
	secret    string
	secrets   []string // the key's secret, then the previous key's
	siteTag   string
	collector string // base URL, no trailing slash, no /_s
	client    *http.Client
	api       *Client // the visitors API, with the same key, collector, client and timeout
	onError   func(error)
	timeout   time.Duration
	health    *health

	collect          collectSettings
	skipped          func(string) bool
	ignored          func(string) bool // nil: no Ignore list
	ignoreIf         func(*http.Request) bool
	forward          bool
	watchSessionless bool
	inject           bool
	tags             tagSettings
	block            *blockConfig
	required         func(string) bool // nil: no Require routes
	allowed          func(string) bool // nil: no Allow list
	denyMaps         bool
	clientIP         clientIPConfig
	platform         string
	blocking         string
	flushInterval    time.Duration
	dryInterval      time.Duration

	mu            sync.Mutex
	grace         map[string]*graceEntry
	refresh       map[string]*refreshEntry
	cooling       map[string]float64
	paceDocs      *allowance
	paceAPI       *allowance
	paceMisses    *allowance
	pushed        map[string]pushedEntry
	queue         []serverEvent
	crowd         map[string]*crowdEntry
	crowdWarned   bool
	reads         int
	badSignatures int
	readsSince    int64
	dryCounts     map[Reason]int
	lastUrgent    int64 // when a summary last went out at once (Unix ms)

	proxyFailing atomic.Bool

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
	vid    string // the visitor the collector named ("" for none)
}

type crowdEntry struct {
	sids  map[string]bool
	since int64
}

var debugEnvRe = regexp.MustCompile(`(?i)^(?:1|true|yes)$`)

// dryRunEvery is how often a dry run's decisions are logged (tests shorten it).
var dryRunEvery = time.Minute

// production: the environment says so (REGUARD_ENV, else ENV). Go has no convention of its own.
func production() bool {
	env := os.Getenv("REGUARD_ENV")
	if env == "" {
		env = os.Getenv("ENV")
	}
	return env == "production"
}

// keyShape describes a key for log lines, never its secret.
func keyShape(key string) string {
	quoted := ""
	if len(key) >= 2 && strings.ContainsRune(`"'`, rune(key[0])) && strings.ContainsRune(`"'`, rune(key[len(key)-1])) {
		quoted = " (it has quotes around it: remove them)"
	}
	head := key
	if utf8.RuneCountInString(key) > 4 {
		head = string([]rune(key)[:4])
	}
	return fmt.Sprintf("%q, %d characters%s", head+"…", utf8.RuneCountInString(key), quoted)
}

// New checks the options and creates the middleware. An option it can't use is a *ConfigError,
// reported even when no key is set. With no usable key it passes every request through untouched
// (and logs that once), so local development keeps working.
func New(opts Options) (*Reguard, error) {
	cfg, err := checkOptions(opts)
	if err != nil {
		return nil, err
	}
	log := &logger{custom: cfg.logger, debugging: cfg.debug || debugEnvRe.MatchString(os.Getenv("REGUARD_DEBUG"))}
	key := cfg.key
	if key == "" {
		key = os.Getenv("REGUARD_KEY")
	}
	key = sign.TrimJS(key)
	parsed := parseSiteKey(key)
	if parsed == nil || parsed.Site == "" {
		level := slog.LevelWarn
		if production() {
			level = slog.LevelError
		}
		switch {
		case key == "":
			log.once("no-key", level, "REGUARD_KEY is not set: passing every request through (no script, no verdicts, no blocking).")
		case parsed != nil:
			log.once("no-key", level, "this key has no site id (a key from before v0.4): use the rgk.… key from your dashboard. Passing every request through.")
		default:
			log.once("no-key", level, fmt.Sprintf("REGUARD_KEY isn't a Reguard key (expected rgk.<site>.v<n>.<secret>; got %s). Passing every request through.", keyShape(key)))
		}
		return &Reguard{log: log, since: time.Now()}, nil
	}

	site := parsed.Site
	secrets := []string{parsed.Secret}
	previous, explicit := cfg.previousKey, cfg.previousKey != ""
	if !explicit {
		previous = os.Getenv("REGUARD_KEY_PREVIOUS")
	}
	if previous = sign.TrimJS(previous); previous != "" {
		prev := parseSiteKey(previous)
		switch {
		case prev == nil || prev.Site == "" || prev.Site != site:
			if explicit {
				return nil, configErr("PreviousKey", CodeInvalidValue, "must be an earlier rgk."+site+".… key for the same site")
			}
			log.once("bad-previous", slog.LevelWarn, "REGUARD_KEY_PREVIOUS isn't an earlier key for site "+site+": ignored.")
		case prev.Secret != parsed.Secret:
			secrets = append(secrets, prev.Secret)
		}
	}
	collector := collectorBase(cfg.collector)

	rg := &Reguard{
		enabled:          true,
		log:              log,
		site:             site,
		key:              key,
		secret:           parsed.Secret,
		secrets:          secrets,
		siteTag:          site + "." + b64url(mac(parsed.Secret, "prefix:"+site))[:16],
		collector:        collector,
		onError:          cfg.onError,
		timeout:          cfg.timeout,
		health:           newHealth(log, time.Now),
		collect:          cfg.collect,
		ignoreIf:         cfg.ignoreIf,
		forward:          cfg.collect.Requests,
		watchSessionless: cfg.watchSessionless,
		inject:           cfg.inject,
		block:            cfg.block,
		clientIP:         cfg.clientIP,
		platform:         envPlatform(),
		flushInterval:    cfg.flushInterval,
		dryInterval:      dryRunEvery,
		grace:            map[string]*graceEntry{},
		refresh:          map[string]*refreshEntry{},
		cooling:          map[string]float64{},
		pushed:           map[string]pushedEntry{},
		crowd:            map[string]*crowdEntry{},
		readsSince:       nowMs(),
		dryCounts:        map[Reason]int{},
	}
	rg.client = proxyClient(cfg.httpClient)
	rg.api = newClient(key, collector, rg.client, cfg.timeout)
	// Protections ignore case (routers that match paths case-insensitively serve /API/x as /api/x);
	// exemptions match exactly.
	rg.skipped = protectionMatcher(rg.collect.Skip)
	if len(cfg.ignore) > 0 {
		rg.ignored = protectionMatcher(cfg.ignore)
	}
	b := rg.block
	if b != nil {
		if b.require != nil {
			rg.required = protectionMatcher(b.require)
		}
		if len(b.allow) > 0 {
			rg.allowed = skipMatcher(b.allow)
		}
		if p := b.pace; p != nil {
			rate := func(r PaceRate) *allowance { return newAllowance(float64(r.Burst), r.PerSecond/1000, 50_000) }
			rg.paceDocs, rg.paceAPI, rg.paceMisses = rate(p.Documents), rate(p.API), rate(p.NotFound)
		}
	}
	maps := cfg.sourceMaps
	if maps == "" {
		maps = SourceMapsAllow
		if !b.allDry() {
			maps = SourceMapsDeny // only while something is enforced
		}
	}
	rg.denyMaps = maps == SourceMapsDeny
	rg.tags = tagSettings{site: site, collect: rg.collect, fresh: freshSeconds(b), cookieDomain: cfg.cookieDomain}
	dry := []string{}
	if b != nil {
		for _, r := range blockReasons {
			if b.dryRun[r] {
				dry = append(dry, string(r))
			}
		}
	}
	switch {
	case b == nil:
		rg.blocking = "off"
	case len(dry) == len(blockReasons):
		rg.blocking = "dry run"
	case len(dry) > 0:
		rg.blocking = "partial dry run"
	default:
		rg.blocking = "on"
	}
	if rg.forward || len(dry) > 0 {
		rg.kick = make(chan struct{}, 1)
		rg.stop = make(chan struct{})
		rg.done = make(chan struct{})
		go rg.loop(len(dry) > 0)
	}
	if log.debugging {
		previousNote, dryNote, host, mapsNote := "", "", "", "allowed"
		if len(secrets) > 1 {
			previousNote = ", plus the previous key"
		}
		if len(dry) > 0 && len(dry) < len(blockReasons) {
			dryNote = " (dry run: " + strings.Join(dry, ", ") + ")"
		}
		if rg.platform != "" {
			host = " (host: " + rg.platform + ")"
		}
		if rg.denyMaps {
			mapsNote = "denied"
		}
		log.debug(fmt.Sprintf("on for site %s (key v%d, fingerprint %s%s); collector %s; blocking %s%s; client address %s%s; source maps %s",
			site, parsed.Version, keyFingerprint(parsed.Secret), previousNote, collector, rg.blocking, dryNote, rg.clientIP.describe(), host, mapsNote))
	}
	return rg, nil
}

// collectorBase is where Reguard answers (the option, else $REGUARD_COLLECTOR, else
// DefaultCollector) without trailing slashes or /_s, as the Node SDK's collectorBase has it.
func collectorBase(collector string) string {
	if collector == "" {
		collector = os.Getenv("REGUARD_COLLECTOR")
	}
	if collector == "" {
		collector = DefaultCollector
	}
	return strings.TrimSuffix(strings.TrimRight(collector, "/"), "/_s")
}

// MustNew is New for options known to be right: it panics with the *ConfigError.
func MustNew(opts Options) *Reguard {
	rg, err := New(opts)
	if err != nil {
		panic(err)
	}
	return rg
}

// proxyClient copies a custom client without its cookie jar (the visitor's cookies are never
// Reguard's to keep) and never follows redirects (the browser should see them).
func proxyClient(c *http.Client) *http.Client {
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if c != nil {
		cp := *c
		cp.Jar = nil
		cp.CheckRedirect = noRedirect
		return &cp
	}
	return &http.Client{CheckRedirect: noRedirect}
}

// keyFingerprint is a short public fingerprint of a key's secret: safe to log, and the dashboard
// shows the same one.
func keyFingerprint(secret string) string {
	sum := sha256.Sum256([]byte("reguard-key:" + secret))
	return b64url(sum[:])[:8]
}

// Site is the site id read from the key ("" when no key is configured).
func (rg *Reguard) Site() string {
	if rg == nil {
		return ""
	}
	return rg.site
}

// Status is the middleware's state, for health endpoints.
type Status struct {
	// Enabled is false when no key is configured (everything passes through).
	Enabled bool   `json:"enabled"`
	Site    string `json:"site,omitempty"`
	// KeyFingerprint is a short fingerprint of the key (the dashboard shows the same one), never
	// the key.
	KeyFingerprint string `json:"keyFingerprint,omitempty"`
	// Collector is what the last summaries to Reguard saw, or HealthOff when summaries are off.
	Collector HealthState `json:"collector"`
	Since     time.Time   `json:"since"`
	LastError string      `json:"lastError,omitempty"`
	// FailOpen: Require routes aren't enforced right now (Reguard unreachable, key rejected, plan
	// paused).
	FailOpen bool `json:"failOpen"`
	// Queued is how many summaries wait to be sent.
	Queued int `json:"queued"`
	// Blocking is "off", "on", "dry run" or "partial dry run".
	Blocking string `json:"blocking"`
}

// processStart is when this package was loaded: a nil *Reguard's Status has been off since then.
var processStart = time.Now()

// Status reports whether Reguard is on and reachable.
func (rg *Reguard) Status() Status {
	if rg == nil {
		return Status{Collector: HealthOff, Since: processStart, Blocking: "off"}
	}
	if !rg.enabled {
		return Status{Collector: HealthOff, Since: rg.since, Blocking: "off"}
	}
	state, since, lastError := rg.health.snapshot()
	if !rg.forward {
		state = HealthOff
	}
	rg.mu.Lock()
	queued := len(rg.queue)
	rg.mu.Unlock()
	return Status{
		Enabled:        true,
		Site:           rg.site,
		KeyFingerprint: keyFingerprint(rg.secret),
		Collector:      state,
		Since:          since,
		LastError:      lastError,
		FailOpen:       rg.health.failOpen(),
		Queued:         queued,
		Blocking:       rg.blocking,
	}
}

// ScriptTag is the script tag for this site, for pages that don't get it added (NoInject, pages
// you render yourself). A nonce is added when it looks like one ("" for none); pages whose
// Content-Security-Policy allows scripts by nonce get it added automatically. Empty when no key
// is configured.
func (rg *Reguard) ScriptTag(nonce string) template.HTML {
	if rg == nil || !rg.enabled {
		return ""
	}
	return template.HTML(renderScriptTag(rg.tags, nonce)) // every attribute is escaped
}

// Handler wraps next: Reguard's paths are served, pages get the tag, the verdict is put on every
// request's context, flagged visitors are answered (with Block) and requests are summarized.
// Without a key it only puts a nil verdict on the context, and keeps one an outer instance already
// put there (a test's own keyed middleware around the app's).
func (rg *Reguard) Handler(next http.Handler) http.Handler {
	if rg == nil || !rg.enabled {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if stateOf(r.Context()) == nil {
				r = withState(r, nil, nil, "")
			}
			next.ServeHTTP(w, r)
		})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { rg.serve(w, r, next) })
}

// Middleware is Handler as a func(http.Handler) http.Handler, for routers' Use (chi, gorilla/mux).
func (rg *Reguard) Middleware(next http.Handler) http.Handler { return rg.Handler(next) }

func nowMs() int64 { return time.Now().UnixMilli() }

// requestTarget is the request target as the client sent it (RequestURI).
func requestTarget(r *http.Request) string {
	if r.RequestURI != "" {
		return r.RequestURI
	}
	return r.URL.RequestURI()
}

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

// visitorHash is a keyed hash of the visitor's address (never the address itself): what
// summaries, pushed flags, the /_s/* visitor header, pace and grace key a visitor by. An IPv6
// address counts by its /64 (addressKey), which its owner can rotate through freely.
func visitorHash(secret, address string) string {
	if k := addressKey(address); k != "" {
		address = k
	}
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

// secureRequest: whether the browser reached this site securely (HTTPS or loopback); nil when
// nothing says.
func secureRequest(r *http.Request) *bool {
	t, f := true, false
	proto := ""
	if p, ok := header(r, "x-forwarded-proto"); ok {
		proto = strings.ToLower(sign.TrimJS(strings.SplitN(p, ",", 2)[0]))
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

// resolve is the visitor's address (see Options.ClientIP), worked out once per request.
func (rg *Reguard) resolve(r *http.Request) resolvedAddress {
	req := addressRequest{peer: peerOf(r), header: func(n string) (string, bool) { return header(r, n) }}
	if fn := rg.clientIP.fn; fn != nil {
		custom := ""
		func() {
			defer func() {
				if e := recover(); e != nil {
					rg.log.once("clientIp-panicked", slog.LevelWarn, fmt.Sprintf("ClientIP.Func panicked (%v): using the connecting address", e))
				}
			}()
			custom = fn(r)
		}()
		if ip := normalizeIP(custom); ip != "" {
			return resolvedAddress{address: ip, internal: !isPublicIP(ip), via: "custom"}
		}
		return resolveClientAddress(req, clientIPConfig{mode: ClientIPSocket}, "")
	}
	return resolveClientAddress(req, rg.clientIP, rg.platform)
}

// safeIf calls a predicate of yours; a panic counts as false (and is logged once).
func (rg *Reguard) safeIf(fn func(*http.Request) bool, r *http.Request, name string) (out bool) {
	if fn == nil {
		return false
	}
	defer func() {
		if e := recover(); e != nil {
			rg.log.once(name+"-panicked", slog.LevelWarn, fmt.Sprintf("%s panicked (%v): treated as false", name, e))
			out = false
		}
	}()
	return fn(r)
}

// serve is the middleware's request path, in the same order as the Node SDK's reguard().
func (rg *Reguard) serve(w http.ResponseWriter, r *http.Request, next http.Handler) {
	target := requestTarget(r)
	p := canonicalPath(target)
	addr := rg.resolve(r) // before anything that signs the visitor's keyed hash
	if isReguardPath(p.decoded) {
		rg.proxy(w, r, p, target, addr)
		return
	}
	rw, r2, handled := rg.before(w, r, target, p, addr)
	if rw == nil {
		next.ServeHTTP(w, withState(r, nil, nil, "")) // our own code failed: serve the request untouched
		return
	}
	if !handled {
		rg.run(next, rw, r2)
	}
	rg.after(rw)
}

// run calls your handler. If it panics, the summary is recorded with a 500 and the panic goes on,
// untouched, to net/http (nothing more is written to the response).
func (rg *Reguard) run(next http.Handler, rw *responseWriter, r *http.Request) {
	finished := false
	defer func() {
		if !finished {
			rg.recordPanic(rw)
		}
	}()
	next.ServeHTTP(rw, r)
	finished = true
}

// before runs everything that happens ahead of your handler. handled: the response was answered
// here (source map, pace, block). A nil writer means something of ours failed.
func (rg *Reguard) before(w http.ResponseWriter, r *http.Request, target string, p canonical, addr resolvedAddress) (rw *responseWriter, out *http.Request, handled bool) {
	defer func() {
		if e := recover(); e != nil {
			rg.onError(fmt.Errorf("reguard: %v", e))
			if rw != nil && rw.wroteHeader {
				out, handled = r, true // a response was already started: let it finish
				return
			}
			rw, out, handled = nil, r, false
		}
	}()
	rw = &responseWriter{w: w, rg: rg, req: r, target: target, started: nowMs(), addr: addr}
	rg.watchCrowd(r, addr)
	rw.track = rg.tracks(r, p)
	if rw.track {
		rw.captureBody()
	}
	if rg.denyMaps {
		if isSourceMapPath(p) {
			rw.Header().Set("Cache-Control", "no-store")
			rw.WriteHeader(http.StatusNotFound)
			return rw, r, true
		}
		rw.stripMaps = true
	}
	b := rg.block
	exempt := b == nil || rg.exempt(r, p)
	var decision *Decision
	if b != nil && !exempt {
		if kind := rg.paceOf(rw, r, p, addr); kind != "" {
			d := rg.decide(ReasonPace, p, nil, kind, addr)
			if rg.act(rw, r, d) {
				return rw, r, true
			}
			decision = d
		}
	}
	// Pages the site keeps out of Reguard get no tag (and no summaries). Blocking still applies
	// there, from the verdict the visitor earned elsewhere.
	rw.injectWanted = rg.inject && !matchesEither(rg.skipped, p)
	browser := rg.readVerdict(cookieHeader(r))
	pushed := rg.pushedFor(r, browser != nil, addr)
	v := mergeVerdicts(browser, pushed)
	// A dry-run decision earlier in this request (pace) never stops an enforced one here.
	if b != nil && !exempt {
		var reason Reason
		switch {
		case browser.Flagged(b.labels, b.minStage):
			reason = ReasonFlagged
		case pushed.Flagged(b.labels, b.minStage):
			reason = ReasonFlaggedServer
		}
		now := float64(nowMs())
		fresh := browser != nil && now-(float64(browser.Exp)-verdictTTL) <= b.maxAgeMs
		visitor := rg.visitorOf(addr)
		if rg.required != nil && fresh {
			rg.mu.Lock()
			if g := rg.grace[visitor]; g != nil {
				g.pages = 0 // the script is alive on this visitor's pages
			}
			rg.mu.Unlock()
		}
		if reason == "" && rg.required != nil && matchesEither(rg.required, p) && !fresh && !isPreflight(r) {
			if rg.health.failOpen() {
				state, _, _ := rg.health.snapshot()
				rg.log.debug(fmt.Sprintf("require not enforced for %s: Reguard is %s", p.decoded, state))
			} else if !rg.requireAllows(browser, visitor, now) {
				reason = ReasonRequire
			}
		}
		if reason != "" {
			d := rg.decide(reason, p, v, "", addr)
			// One decision per request: an enforced one answers (and replaces a dry-run one in the
			// summary); a second dry run keeps the first, without acting or calling OnBlock again.
			if !d.DryRun || decision == nil {
				if !d.DryRun {
					rw.injectWanted = false
				}
				r2 := withState(r, v, decision, b.contact)
				rw.req = r2
				if rg.act(rw, r2, d) {
					return rw, r2, true
				}
				decision = d
			}
		}
		if rg.required != nil && !matchesEither(rg.required, p) && r.Method != http.MethodHead && wantsPage(r) && visitor != "" {
			rw.onHeaders = append(rw.onHeaders, rg.openGrace(visitor, fresh))
		}
	}
	contact := ""
	if b != nil {
		contact = b.contact
	}
	out = withState(r, v, decision, contact)
	rw.req = out
	return rw, out, false
}

// tracks: this request gets a summary.
func (rg *Reguard) tracks(r *http.Request, p canonical) bool {
	if !rg.forward || isReguardPath(p.decoded) || strings.HasPrefix(p.raw, "/_s/") || matchesEither(rg.skipped, p) {
		return false
	}
	if rg.ignored != nil && matchesEither(rg.ignored, p) {
		return false
	}
	return !rg.safeIf(rg.ignoreIf, r, "IgnoreIf")
}

// exempt: Block.Allow (both forms of the path must match) or Block.AllowIf.
func (rg *Reguard) exempt(r *http.Request, p canonical) bool {
	if rg.allowed != nil && matchesBoth(rg.allowed, p) {
		return true
	}
	return rg.safeIf(rg.block.allowIf, r, "Block.AllowIf")
}

func (rg *Reguard) decide(reason Reason, p canonical, v *Verdict, kind PaceKind, addr resolvedAddress) *Decision {
	b := rg.block
	d := &Decision{Reason: reason, DryRun: b.dryRun[reason], Status: http.StatusTooManyRequests, RetryAfter: retryAfter[reason], Pace: kind, Claims: []Claim{}, Verdict: v, Path: p.decoded, ClientIP: addr.address}
	if reason == ReasonFlagged || reason == ReasonFlaggedServer {
		d.Status = b.status
		if v != nil {
			d.Claims = v.Claims
		}
	}
	return d
}

// act reports a decision and answers for the app unless it's a dry run. True when Reguard
// answered.
func (rg *Reguard) act(rw *responseWriter, r *http.Request, d *Decision) bool {
	rw.decision = d
	if d.Reason == ReasonPace && d.Pace != "" {
		rw.pace = d.Pace
	}
	if f := rg.block.onBlock; f != nil {
		func() {
			defer func() {
				if e := recover(); e != nil {
					rg.log.once("onBlock-panicked", slog.LevelWarn, fmt.Sprintf("Block.OnBlock panicked: %v", e))
				}
			}()
			f(d, r)
		}()
	}
	if rg.log.debugging {
		verb, pace := "blocked", ""
		if d.DryRun {
			verb = "would block"
		}
		if d.Pace != "" {
			pace = " (" + string(d.Pace) + ")"
		}
		rg.log.debug(fmt.Sprintf("%s %s %s: %s%s from %s", verb, r.Method, d.Path, d.Reason, pace, d.ClientIP))
	}
	if d.DryRun {
		rg.mu.Lock()
		rg.dryCounts[d.Reason]++
		rg.mu.Unlock()
		return false
	}
	rg.answer(rw, r, d)
	return true
}

// answer sends Block.Respond's answer, or the default one when there is none, it panics or it
// doesn't answer.
func (rg *Reguard) answer(rw *responseWriter, r *http.Request, d *Decision) {
	if respond := rg.block.respond; respond != nil {
		panicked := false
		func() {
			defer func() {
				if e := recover(); e != nil {
					panicked = true
					rg.log.once("respond-panicked", slog.LevelError, fmt.Sprintf("Block.Respond panicked (%v): sent the default answer instead", e))
				}
			}()
			respond(rw, r, d)
		}()
		if rw.wroteHeader || rw.hijacked {
			return
		}
		if !panicked {
			rg.log.once("respond-silent", slog.LevelWarn, "Block.Respond didn't answer the request: sent the default answer")
		}
	}
	DefaultBlockResponse(rw, r, d)
}

// requireAllows spends a refresh or grace allowance on a Require request without a fresh verdict;
// false when there is none left.
func (rg *Reguard) requireAllows(browser *Verdict, visitor string, now float64) bool {
	b := rg.block
	rg.mu.Lock()
	defer rg.mu.Unlock()
	// A verified verdict that has aged (an open page back from idle; its script refreshes as the
	// page calls): a few calls, once per verdict. A lifted cookie gets these once.
	var re *refreshEntry
	if browser != nil {
		k := browser.Sid + ":" + strconv.FormatInt(browser.Exp, 10)
		if re = rg.refresh[k]; re == nil {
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
		return true
	}
	if g := rg.grace[visitor]; visitor != "" && g != nil && now-g.at <= b.graceMs && g.left > 0 {
		g.left--
		return true
	}
	return false
}

// openGrace is what a page served to this visitor does once its headers go out: only a page
// actually served (an HTML answer, which carries the tag) opens a grace and counts as a page; a
// redirect loads no script, so it does neither.
func (rg *Reguard) openGrace(visitor string, fresh bool) func(int, string) {
	b := rg.block
	return func(status int, contentType string) {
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

// visitorOf keys grace by the visitor's keyed hash (none with Collect.Addresses "off").
func (rg *Reguard) visitorOf(a resolvedAddress) string {
	if rg.collect.Addresses == "off" {
		return ""
	}
	return visitorHash(rg.secret, a.address)
}

// watchCrowd: one address carrying many different browser sessions means a proxy's address is
// being read instead of the visitors'; pace and visitor flags would then hit everyone behind it.
func (rg *Reguard) watchCrowd(r *http.Request, a resolvedAddress) {
	if a.internal || a.address == "" {
		return
	}
	sid, _ := cookieValue(cookieHeader(r), sessionCookie)
	if sid == "" {
		return
	}
	now := nowMs()
	rg.mu.Lock()
	if rg.crowdWarned {
		rg.mu.Unlock()
		return
	}
	c := rg.crowd[a.address]
	if c == nil || now-c.since > 10*60_000 {
		if len(rg.crowd) > 10_000 {
			rg.crowd = map[string]*crowdEntry{}
		}
		c = &crowdEntry{sids: map[string]bool{}, since: now}
		rg.crowd[a.address] = c
	}
	c.sids[sid] = true
	warn := len(c.sids) >= 200
	if warn {
		rg.crowdWarned = true
		rg.crowd = nil
	}
	rg.mu.Unlock()
	if warn {
		rg.log.warn(fmt.Sprintf("200 different browser sessions came from one address (%s, read from %s) within 10 minutes. Reguard is probably reading a proxy's address instead of your visitors': set ClientIP (reguard.site/docs/production/#visitor-addresses).", a.address, a.via))
	}
}

// paceOf reports whether this request is over pace (and which limit), counting it if not.
func (rg *Reguard) paceOf(rw *responseWriter, r *http.Request, p canonical, a resolvedAddress) PaceKind {
	pace := rg.block.pace
	if pace == nil || a.internal {
		return "" // your own servers are never paced
	}
	now := float64(nowMs())
	// A person's browser (fetch metadata, Accept-Language, client hints that match) is never paced
	// by address, so people behind one office or carrier address are never slowed; one added header
	// isn't enough.
	browser := presentsAsBrowser(requestBrowserHeaders(r, nil))
	var tool *toolMatch
	if !browser {
		tool = toolOf(headerValue(r, "user-agent"))
	}
	if !browser && !(tool != nil && benignFamilies[tool.Family]) {
		key := "v:" + visitorHash(rg.secret, a.address)
		rw.afterFinish = append(rw.afterFinish, func(status int) {
			if status != 404 && status != 405 && status != 410 {
				return
			}
			at := float64(nowMs())
			rg.mu.Lock()
			defer rg.mu.Unlock()
			if !rg.paceMisses.take(key, at) {
				rg.cooling[key] = at + 1000/pace.NotFound.PerSecond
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
		rg.mu.Unlock()
		if cooling {
			return PaceNotFound
		}
		get := func(n string) (string, bool) { return header(r, n) }
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && requestKind(p.decoded, false) == "document" && !isSpeculative(get) {
			// Refused when the bucket is empty; a token is taken only once the answer turns out to be
			// a page (HTML, not a redirect or 204), so JSON APIs and SSR calls never use it up.
			rg.mu.Lock()
			has := rg.paceDocs.has(key, now)
			rg.mu.Unlock()
			if !has {
				return PaceDocument
			}
			rw.onHeaders = append(rw.onHeaders, func(status int, contentType string) {
				if htmlTypeRe.MatchString(asciiLower(contentType)) && !(status >= 300 && status < 400) && status != http.StatusNoContent {
					rg.mu.Lock()
					rg.paceDocs.take(key, float64(nowMs()))
					rg.mu.Unlock()
				}
			})
		}
	}
	if rg.required != nil && matchesEither(rg.required, p) {
		k := ""
		if sid, _ := cookieValue(cookieHeader(r), sessionCookie); sid != "" {
			k = "s:" + sid
		} else {
			k = "v:" + visitorHash(rg.secret, a.address)
		}
		rg.mu.Lock()
		ok := rg.paceAPI.take(k, now)
		rg.mu.Unlock()
		if !ok {
			return PaceAPI
		}
	}
	return ""
}

// readVerdict verifies the visitor's verdict from the Cookie header with the key, then the
// previous key; nil when absent, forged, expired or another session's.
func (rg *Reguard) readVerdict(cookies string) *Verdict {
	if token, _ := cookieValue(cookies, verdictCookie); token != "" {
		sid, hasSid := cookieValue(cookies, sessionCookie)
		now := nowMs()
		for _, s := range rg.secrets {
			if v := verifyVerdict(s, token, rg.site, sid, hasSid, now); v != nil {
				v.Source = SourceBrowser
				return v
			}
		}
	}
	if strings.Contains(cookies, "_sv=") {
		rg.watchSignatures(cookies)
	}
	return nil
}

// watchSignatures: when most verdicts that look current fail their signature, the key is wrong
// for this site or was rotated. Said once.
func (rg *Reguard) watchSignatures(cookies string) {
	now := nowMs()
	current := looksCurrent(rg.site, cookies, now)
	rg.mu.Lock()
	if now-rg.readsSince > 10*60_000 {
		rg.reads, rg.badSignatures, rg.readsSince = 0, 0, now
	}
	rg.reads++
	warn := false
	if current {
		rg.badSignatures++
		warn = rg.badSignatures >= 20 && rg.badSignatures*2 > rg.reads
	}
	rg.mu.Unlock()
	if warn {
		rg.log.once("bad-signatures", slog.LevelError, "most visitors' verdicts carry a signature this key doesn't match: REGUARD_KEY is wrong for this site, or was replaced more than 24 hours ago. Copy the current key from the dashboard (API keys).")
	}
}

// pushedFor is what the collector last said about this request's session or visitor; nil when
// nothing is flagged. Visitor flags are keyed by the address, which offices and carriers share:
// they only apply to requests without a verified verdict from a public address that don't present
// as a person's browser, never to a person's live session or your own servers. A browser runs the
// page and earns its own verdict, so a claim about its address (a scanner on the same office or
// carrier network) never applies to it, even before that verdict.
func (rg *Reguard) pushedFor(r *http.Request, verified bool, a resolvedAddress) *Verdict {
	rg.mu.Lock()
	empty := len(rg.pushed) == 0
	rg.mu.Unlock()
	if empty {
		return nil
	}
	sid, _ := cookieValue(cookieHeader(r), sessionCookie)
	var keys []string
	if sid != "" {
		keys = append(keys, "s:"+sid)
	}
	if rg.collect.Addresses != "off" && !verified && !a.internal && a.address != "" && !presentsAsBrowser(requestBrowserHeaders(r, nil)) {
		keys = append(keys, "v:"+visitorHash(rg.secret, a.address))
	}
	now := nowMs()
	var claims []Claim
	vid := "" // the session's visitor, else the address's
	rg.mu.Lock()
	for _, k := range keys {
		if e, ok := rg.pushed[k]; ok && e.until > now {
			claims = append(claims, e.claims...)
			if vid == "" {
				vid = e.vid
			}
		}
	}
	rg.mu.Unlock()
	if len(claims) == 0 {
		return nil
	}
	return pushedVerdict(sid, rg.site, claims, now, vid)
}

// after runs once your handler has returned: the rest of the page goes out, then the summary.
func (rg *Reguard) after(rw *responseWriter) {
	defer func() {
		if e := recover(); e != nil {
			rg.onError(fmt.Errorf("reguard: %v", e))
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
		rg.record(rw, rw.status)
	}
}

// recordPanic records the summary of a request whose handler panicked, as a 500.
func (rg *Reguard) recordPanic(rw *responseWriter) {
	defer func() {
		// Catches only a panic of our own here; the handler's goes on.
		if e := recover(); e != nil {
			rg.onError(fmt.Errorf("reguard: %v", e))
		}
	}()
	if rw.hijacked || !rw.track {
		return
	}
	rg.record(rw, http.StatusInternalServerError)
}
