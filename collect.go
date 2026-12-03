package reguard

import (
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"
)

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
	// NoRequests stops request summaries from your server (the same as Options.NoForward).
	NoRequests bool
	// Skip lists pages Reguard never runs on or reports, e.g. "/account/*" (which also covers
	// "/account"). `*` matches anything.
	Skip []string
}

type collectSettings struct {
	Pages     string   `json:"pages"`
	Addresses string   `json:"addresses"`
	Behavior  bool     `json:"behavior"`
	Requests  bool     `json:"requests"`
	Skip      []string `json:"skip"`
}

type collectReport struct {
	Pages     string `json:"pages"`
	Addresses string `json:"addresses"`
	Behavior  bool   `json:"behavior"`
}

func defaultCollect() collectSettings {
	return collectSettings{Pages: "masked", Addresses: "hashed", Behavior: true, Requests: true, Skip: []string{}}
}

func (c collectSettings) report() collectReport {
	return collectReport{Pages: c.Pages, Addresses: c.Addresses, Behavior: c.Behavior}
}

// URL path characters, without the comma that separates patterns in data-skip.
var skipPattern = regexp.MustCompile(`^/[\w\-.~%!$&'()*+;=:@/]{0,199}$`)

const maxSkip = 50

// flag reads true/false from a boolean or an attribute-style string ("on", "yes", "1", ...).
func flag(v any) (bool, bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "on", "true", "1", "yes":
			return true, true
		case "off", "false", "0", "no":
			return false, true
		}
	}
	return false, false
}

func jsonText(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

// resolveCollectValue validates collect settings given as decoded JSON (the same rules as the
// Node SDK and the browser script): anything not understood is reported through warn and replaced
// by its default; unknown fields are ignored.
func resolveCollectValue(input any, warn func(string)) collectSettings {
	out := defaultCollect()
	if input == nil {
		return out
	}
	c, ok := input.(map[string]any)
	if !ok {
		warn("collect should be an object; using the defaults")
		return out
	}
	bad := func(name string, value any, allowed string) {
		warn(fmt.Sprintf("collect.%s = %s isn't %s; using the default", name, jsonText(value), allowed))
	}
	if v, ok := c["pages"]; ok {
		if s, isStr := v.(string); isStr && (s == "masked" || s == "hashed" || s == "off") {
			out.Pages = s
		} else {
			bad("pages", v, `"masked", "hashed" or "off"`)
		}
	}
	if v, ok := c["addresses"]; ok {
		if s, isStr := v.(string); isStr && (s == "hashed" || s == "off") {
			out.Addresses = s
		} else {
			bad("addresses", v, `"hashed" or "off"`)
		}
	}
	for _, name := range []string{"behavior", "requests"} {
		v, ok := c[name]
		if !ok {
			continue
		}
		b, known := flag(v)
		if !known {
			bad(name, v, "true or false")
			continue
		}
		if name == "behavior" {
			out.Behavior = b
		} else {
			out.Requests = b
		}
	}
	if v, ok := c["skip"]; ok {
		var list []any
		switch x := v.(type) {
		case string:
			for _, s := range strings.Split(x, ",") {
				list = append(list, s)
			}
		case []any:
			list = x
		default:
			bad("skip", v, "a list of paths")
		}
		for _, raw := range list {
			p := raw
			if s, isStr := raw.(string); isStr {
				p = strings.TrimSpace(s)
				if p == "" {
					continue
				}
			}
			if s, isStr := p.(string); isStr && skipPattern.MatchString(s) && len(out.Skip) < maxSkip {
				out.Skip = append(out.Skip, s)
			} else {
				bad("skip", p, fmt.Sprintf(`a path that starts with "/" (at most %d of them)`, maxSkip))
			}
		}
	}
	return out
}

// value turns the Go options into the shape resolveCollectValue validates.
func (c Collect) value() map[string]any {
	m := map[string]any{}
	if c.Pages != "" {
		m["pages"] = c.Pages
	}
	if c.Addresses != "" {
		m["addresses"] = c.Addresses
	}
	if c.NoBehavior {
		m["behavior"] = false
	}
	if c.NoRequests {
		m["requests"] = false
	}
	if c.Skip != nil {
		list := make([]any, len(c.Skip))
		for i, s := range c.Skip {
			list[i] = s
		}
		m["skip"] = list
	}
	return m
}

var warned sync.Map

// warnOnce logs a message the first time this process sees it.
func warnOnce(message string) {
	if _, seen := warned.LoadOrStore(message, true); !seen {
		log.Printf("[reguard] %s", message)
	}
}

// skipMatcher matches skip patterns: `*` matches any characters (slashes included), and a pattern
// ending in "/*" also matches the path without it. Query and fragment are ignored.
func skipMatcher(patterns []string) func(path string) bool {
	if len(patterns) == 0 {
		return func(string) bool { return false }
	}
	res := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		tail := strings.HasSuffix(p, "/*")
		body := p
		if tail {
			body = p[:len(p)-2]
		}
		pieces := strings.Split(body, "*")
		for i, piece := range pieces {
			pieces[i] = regexp.QuoteMeta(piece)
		}
		expr := "^" + strings.Join(pieces, ".*")
		if tail {
			expr += "(?:/.*)?"
		}
		res = append(res, regexp.MustCompile(expr+"$"))
	}
	return func(path string) bool {
		if i := strings.IndexAny(path, "?#"); i >= 0 {
			path = path[:i]
		}
		for _, re := range res {
			if re.MatchString(path) {
				return true
			}
		}
		return false
	}
}

type attr struct{ name, value string }

// collectAttributes are the script tag's data-* attributes for settings that differ from the defaults.
func collectAttributes(c collectSettings) []attr {
	var a []attr
	if c.Pages != "masked" {
		a = append(a, attr{"data-pages", c.Pages})
	}
	if c.Addresses != "hashed" {
		a = append(a, attr{"data-addresses", c.Addresses})
	}
	if !c.Behavior {
		a = append(a, attr{"data-behavior", "off"})
	}
	if len(c.Skip) > 0 {
		a = append(a, attr{"data-skip", strings.Join(c.Skip, ",")})
	}
	return a
}
