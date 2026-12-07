package reguard

import (
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"reguard.site/reguard/internal/sign"
)

// ConfigErrorCode says what is wrong with an option. The SDKs for other languages share these
// codes; the ones Go's compiler already rules out (unknown_option, removed_option, invalid_type)
// never come up here.
type ConfigErrorCode string

// The codes New reports.
const (
	CodeInvalidValue ConfigErrorCode = "invalid_value"
	CodeEmptyList    ConfigErrorCode = "empty_list"
	CodeOutOfRange   ConfigErrorCode = "out_of_range"
)

// ConfigError is what New returns for an option Reguard can't use. Option is its Go path, e.g.
// "Block.MinStage".
type ConfigError struct {
	Option string
	Code   ConfigErrorCode
	detail string
}

func (e *ConfigError) Error() string { return "reguard: " + e.Option + " " + e.detail }

func configErr(option string, code ConfigErrorCode, detail string) *ConfigError {
	return &ConfigError{Option: option, Code: code, detail: detail}
}

// config is Options, checked and with defaults filled in.
type config struct {
	key, previousKey string
	collector        string // the explicit option ("" for the environment or the default)
	inject           bool
	block            *blockConfig
	sourceMaps       SourceMapPolicy // "" for the default
	ignore           []string
	ignoreIf         func(*http.Request) bool
	collect          collectSettings
	watchSessionless bool
	clientIP         clientIPConfig
	cookieDomain     string
	debug            bool
	logger           *slog.Logger
	timeout          time.Duration
	httpClient       *http.Client
	onError          func(error)
	flushInterval    time.Duration
}

// blockConfig is Block, checked.
type blockConfig struct {
	labels          []Label // nil: any label
	status          int
	contact         string // "": none
	minStage        Stage
	dryRun          map[Reason]bool
	allow           []string
	allowIf         func(*http.Request) bool
	respond         func(http.ResponseWriter, *http.Request, *Decision)
	onBlock         func(*Decision, *http.Request)
	require         []string // nil: no Require routes
	maxAgeMs        float64
	graceMs         float64
	graceRequests   int
	gracePages      int
	refreshRequests int
	refreshMs       float64
	pace            *Pace // nil: off
}

// allDry: no reason is enforced (no Block, or a dry run for every reason).
func (b *blockConfig) allDry() bool {
	if b == nil {
		return true
	}
	for _, r := range blockReasons {
		if !b.dryRun[r] {
			return false
		}
	}
	return true
}

// URL path characters, without the comma that separates patterns in data-skip.
var pathPatternRe = regexp.MustCompile(`^/[\w\-.~%!$&'()*+;=:@/]{0,199}$`)

const maxPaths = 50

// checkPaths checks a list of path patterns ("/api/*").
func checkPaths(list []string, option string) ([]string, error) {
	for _, p := range list {
		if !pathPatternRe.MatchString(p) {
			return nil, configErr(option, CodeInvalidValue, `has an entry that isn't a path starting with "/": `+strconv.Quote(p))
		}
	}
	if len(list) > maxPaths {
		return nil, configErr(option, CodeOutOfRange, fmt.Sprintf("can hold at most %d paths (got %d)", maxPaths, len(list)))
	}
	if list == nil {
		return nil, nil
	}
	return append([]string{}, list...), nil
}

func checkInt(v, def, min, max int, option string, none bool) (int, error) {
	switch {
	case v == 0:
		return def, nil
	case none && v == None:
		return 0, nil
	case v < min || v > max:
		return 0, configErr(option, CodeOutOfRange, fmt.Sprintf("must be from %d to %d (got %d)", min, max, v))
	}
	return v, nil
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func checkDuration(v, def, min, max time.Duration, option string, none bool) (time.Duration, error) {
	switch {
	case v == 0:
		return def, nil
	case none && v == None:
		return 0, nil
	case v < min || v > max:
		return 0, configErr(option, CodeOutOfRange, fmt.Sprintf("must be from %v to %v (got %v)", min, max, v))
	}
	return v, nil
}

func checkRate(r, def PaceRate, option string) (PaceRate, error) {
	out := def
	if r.Burst != 0 {
		if r.Burst < 1 || r.Burst > 100_000 {
			return out, configErr(option+".Burst", CodeOutOfRange, fmt.Sprintf("must be from 1 to 100000 (got %d)", r.Burst))
		}
		out.Burst = r.Burst
	}
	if r.PerSecond != 0 {
		if math.IsNaN(r.PerSecond) || math.IsInf(r.PerSecond, 0) {
			return out, configErr(option+".PerSecond", CodeInvalidValue, fmt.Sprintf("must be a finite number (got %v)", r.PerSecond))
		}
		if r.PerSecond < 0.001 || r.PerSecond > 10_000 {
			return out, configErr(option+".PerSecond", CodeOutOfRange, fmt.Sprintf("must be from 0.001 to 10000 (got %v)", r.PerSecond))
		}
		out.PerSecond = r.PerSecond
	}
	return out, nil
}

func oneOf[T ~string](v T, option string, allowed ...T) error {
	for _, a := range allowed {
		if v == a {
			return nil
		}
	}
	q := make([]string, len(allowed))
	for i, a := range allowed {
		q[i] = strconv.Quote(string(a))
	}
	return configErr(option, CodeInvalidValue, fmt.Sprintf("must be one of %s (got %q)", strings.Join(q, ", "), string(v)))
}

// Block.Contact's two shapes, as the Node SDK has them: JavaScript's \s, and the scheme spelled out
// because Go's (?i) would also take "ſ" for "s", which JavaScript's /i doesn't.
var (
	contactEmailRe = regexp.MustCompile(`^[^@<>"'()` + jsSpaceChars + `]+@[^@<>"'()` + jsSpaceChars + `]+\.[^@<>"'()` + jsSpaceChars + `]+$`)
	contactLinkRe  = regexp.MustCompile(`^[Hh][Tt][Tt][Pp][Ss]?://[^<>"'` + jsSpaceChars + `]+$`)
)

var mailtoRe = regexp.MustCompile(`^[Mm][Aa][Ii][Ll][Tt][Oo]:`)

const maxContact = 300

// checkContact checks Block.Contact ("" for none): trimmed, it must be an email address or an
// http(s) link of at most 300 characters (UTF-16 code units, as JavaScript counts them).
func checkContact(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	s := sign.TrimJS(v)
	// A leading "mailto:" (ASCII, any case, as JavaScript's /i folds it) is dropped, never doubled.
	if mailtoRe.MatchString(s) {
		s = s[len("mailto:"):]
	}
	if utf16Len(s) > maxContact || !(contactEmailRe.MatchString(s) || contactLinkRe.MatchString(s)) {
		return "", configErr("Block.Contact", CodeInvalidValue, fmt.Sprintf("must be an email address or an http(s) link of at most %d characters (got %q)", maxContact, v))
	}
	return s, nil
}

// utf16Len is the length of s as JavaScript counts it.
func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		n++
		if r > 0xffff {
			n++ // a surrogate pair
		}
	}
	return n
}

func checkBlock(b *Block) (*blockConfig, error) {
	if b == nil {
		return nil, nil
	}
	c := &blockConfig{dryRun: map[Reason]bool{}, allowIf: b.AllowIf, respond: b.Respond, onBlock: b.OnBlock}
	if b.Labels != nil {
		if len(b.Labels) == 0 {
			return nil, configErr("Block.Labels", CodeEmptyList, "is empty; leave it nil to block on any label")
		}
		for _, l := range b.Labels {
			if err := oneOf(l, "Block.Labels", labels...); err != nil {
				return nil, err
			}
		}
		c.labels = append([]Label{}, b.Labels...)
	}
	if b.DryRun && b.DryRunReasons != nil {
		return nil, configErr("Block.DryRun", CodeInvalidValue, "and Block.DryRunReasons are both set: set DryRun for every reason, or DryRunReasons for some")
	}
	if b.DryRun {
		for _, r := range blockReasons {
			c.dryRun[r] = true
		}
	}
	if b.DryRunReasons != nil {
		if len(b.DryRunReasons) == 0 {
			return nil, configErr("Block.DryRunReasons", CodeEmptyList, "is empty; leave it nil, or set DryRun for every reason")
		}
		for _, r := range b.DryRunReasons {
			if err := oneOf(r, "Block.DryRunReasons", blockReasons...); err != nil {
				return nil, err
			}
			c.dryRun[r] = true
		}
	}
	require, err := checkPaths(b.Require, "Block.Require")
	if err != nil {
		return nil, err
	}
	if len(require) > 0 {
		c.require = require
	}
	if b.NoPace && b.Pace != nil {
		return nil, configErr("Block.NoPace", CodeInvalidValue, "and Block.Pace are both set: leave Pace nil to turn pace off")
	}
	if !b.NoPace {
		p := defaultPace
		if b.Pace != nil {
			if p.Documents, err = checkRate(b.Pace.Documents, defaultPace.Documents, "Block.Pace.Documents"); err != nil {
				return nil, err
			}
			if p.API, err = checkRate(b.Pace.API, defaultPace.API, "Block.Pace.API"); err != nil {
				return nil, err
			}
			if p.NotFound, err = checkRate(b.Pace.NotFound, defaultPace.NotFound, "Block.Pace.NotFound"); err != nil {
				return nil, err
			}
		}
		c.pace = &p
	}
	if c.status, err = checkInt(b.Status, 403, 400, 599, "Block.Status", false); err != nil {
		return nil, err
	}
	if c.contact, err = checkContact(b.Contact); err != nil {
		return nil, err
	}
	c.minStage = StageCandidate
	if b.MinStage != "" {
		if err := oneOf(b.MinStage, "Block.MinStage", stages...); err != nil {
			return nil, err
		}
		c.minStage = b.MinStage
	}
	if c.allow, err = checkPaths(b.Allow, "Block.Allow"); err != nil {
		return nil, err
	}
	maxAge, err := checkDuration(b.RequireMaxAge, time.Minute, time.Second, 10*time.Minute, "Block.RequireMaxAge", false)
	if err != nil {
		return nil, err
	}
	grace, err := checkDuration(b.RequireGrace, 15*time.Second, 0, 10*time.Minute, "Block.RequireGrace", true)
	if err != nil {
		return nil, err
	}
	c.maxAgeMs, c.graceMs = ms(maxAge), ms(grace)
	if c.graceRequests, err = checkInt(b.RequireGraceRequests, 30, 0, 100_000, "Block.RequireGraceRequests", true); err != nil {
		return nil, err
	}
	if c.gracePages, err = checkInt(b.RequireGracePages, 3, 0, 1_000, "Block.RequireGracePages", true); err != nil {
		return nil, err
	}
	if c.refreshRequests, err = checkInt(b.RequireRefreshRequests, 30, 0, 100_000, "Block.RequireRefreshRequests", true); err != nil {
		return nil, err
	}
	refresh, err := checkDuration(b.RequireRefresh, 10*time.Second, 0, 10*time.Minute, "Block.RequireRefresh", true)
	if err != nil {
		return nil, err
	}
	c.refreshMs = ms(refresh)
	return c, nil
}

func checkCollect(c Collect) (collectSettings, error) {
	if c.Pages != "" {
		if err := oneOf(c.Pages, "Collect.Pages", "masked", "hashed", "off"); err != nil {
			return collectSettings{}, err
		}
	}
	if c.Addresses != "" {
		if err := oneOf(c.Addresses, "Collect.Addresses", "hashed", "off"); err != nil {
			return collectSettings{}, err
		}
	}
	if _, err := checkPaths(c.Skip, "Collect.Skip"); err != nil {
		return collectSettings{}, err
	}
	// Checked: resolving can't fall back to a default any more.
	return resolveCollectValue(c.value(), func(string) {}), nil
}

var cookieDomainRe = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// checkCookieDomain normalizes a parent domain ("example.com" or ".example.com") to lower case
// without the dot.
func checkCookieDomain(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	d := strings.TrimPrefix(strings.ToLower(sign.TrimJS(v)), ".")
	if !cookieDomainRe.MatchString(d) {
		return "", configErr("CookieDomain", CodeInvalidValue, fmt.Sprintf("must be a domain like \"example.com\" (got %q)", v))
	}
	return d, nil
}

var collectorRe = regexp.MustCompile(`(?i)^https?://[^/?#` + jsSpaceChars + `]+(?:/[^?#` + jsSpaceChars + `]*)?$`)

// checkOptions checks every option, in the Node SDK's order (the first problem is reported).
func checkOptions(o Options) (*config, error) {
	c := &config{
		key:              o.Key,
		previousKey:      o.PreviousKey,
		inject:           !o.NoInject,
		ignoreIf:         o.IgnoreIf,
		watchSessionless: !o.NoWatchSessionless,
		debug:            o.Debug,
		logger:           o.Logger,
		httpClient:       o.HTTPClient,
		onError:          o.OnError,
	}
	if o.Collector != "" && !collectorRe.MatchString(o.Collector) {
		return nil, configErr("Collector", CodeInvalidValue, fmt.Sprintf("must be an http(s) URL (got %q)", o.Collector))
	}
	c.collector = o.Collector
	var err error
	if c.block, err = checkBlock(o.Block); err != nil {
		return nil, err
	}
	if o.SourceMaps != "" {
		if err := oneOf(o.SourceMaps, "SourceMaps", SourceMapsDeny, SourceMapsAllow); err != nil {
			return nil, err
		}
		c.sourceMaps = o.SourceMaps
	}
	if c.ignore, err = checkPaths(o.Ignore, "Ignore"); err != nil {
		return nil, err
	}
	if c.collect, err = checkCollect(o.Collect); err != nil {
		return nil, err
	}
	if c.clientIP, err = checkClientIP(o.ClientIP); err != nil {
		return nil, err
	}
	if c.cookieDomain, err = checkCookieDomain(o.CookieDomain); err != nil {
		return nil, err
	}
	if c.timeout, err = checkDuration(o.Timeout, 10*time.Second, 100*time.Millisecond, 2*time.Minute, "Timeout", false); err != nil {
		return nil, err
	}
	if c.flushInterval, err = checkDuration(o.FlushInterval, 2*time.Second, 10*time.Millisecond, time.Hour, "FlushInterval", false); err != nil {
		return nil, err
	}
	if c.onError == nil {
		c.onError = func(error) {}
	}
	return c, nil
}
