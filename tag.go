package reguard

import (
	"math"
	"regexp"
	"strconv"
	"strings"

	"reguard.site/reguard/internal/sign"
)

// tagSettings is what goes into a page's script tag.
type tagSettings struct {
	site    string
	collect collectSettings
	// fresh: with Block.Require, how often (seconds) the page must refresh its verdict while it
	// calls your API.
	fresh        int
	cookieDomain string
}

var (
	siteCharsRe = regexp.MustCompile(`[^\w.-]`)
	nonceRe     = regexp.MustCompile(`^[A-Za-z0-9+/=_-]{1,200}$`)
	nonceTokRe  = regexp.MustCompile(`^'nonce-([A-Za-z0-9+/=_-]+)'$`)
	spaceRunRe  = regexp.MustCompile(jsSpace + `+`)
)

var attrEscaper = strings.NewReplacer("&", "&amp;", `"`, "&quot;", "<", "&lt;", ">", "&gt;")

// renderScriptTag is the tag for a page: the site, data choices that differ from the defaults,
// freshness, the cookie domain and a CSP nonce (dropped unless it looks like one).
func renderScriptTag(t tagSettings, nonce string) string {
	attrs := collectAttributes(t.collect)
	if t.fresh > 0 {
		attrs = append(attrs, attr{"data-fresh", strconv.Itoa(t.fresh)})
	}
	if t.cookieDomain != "" {
		attrs = append(attrs, attr{"data-cookie-domain", t.cookieDomain})
	}
	if nonce != "" && nonceRe.MatchString(nonce) {
		attrs = append(attrs, attr{"nonce", nonce})
	}
	var b strings.Builder
	b.WriteString(`<script async src="/_s/sdk.js" data-site="`)
	b.WriteString(siteCharsRe.ReplaceAllString(t.site, ""))
	b.WriteString(`"`)
	for _, a := range attrs {
		b.WriteString(" " + a.name + `="` + attrEscaper.Replace(a.value) + `"`)
	}
	b.WriteString(`></script>`)
	return b.String()
}

// cspNonce is the nonce a page's Content-Security-Policy allows scripts with ('nonce-…' in
// script-src-elem, else script-src, else default-src); "" when it doesn't use one.
func cspNonce(csp string) string {
	if csp == "" {
		return ""
	}
	var directives [][]string
	for _, d := range strings.Split(csp, ";") {
		directives = append(directives, spaceRunRe.Split(strings.TrimFunc(d, sign.IsJSSpace), -1))
	}
	pick := func(name string) []string {
		for _, d := range directives {
			if len(d) > 0 && strings.ToLower(d[0]) == name {
				return d
			}
		}
		return nil
	}
	src := pick("script-src-elem")
	if src == nil {
		src = pick("script-src")
	}
	if src == nil {
		src = pick("default-src")
	}
	for _, tok := range src[min(1, len(src)):] {
		if m := nonceTokRe.FindStringSubmatch(tok); m != nil {
			return m[1]
		}
	}
	return ""
}

// freshSeconds is how often (seconds) the tag asks the page to refresh its verdict on Require
// sites: half the allowed age, at least 5.
func freshSeconds(c *blockConfig) int {
	if c == nil || c.require == nil {
		return 0
	}
	return max(5, int(math.Floor(c.maxAgeMs/2000)))
}
