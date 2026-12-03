package reguard

import (
	"bytes"
	"encoding/json"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// What your server may tell Reguard about one request without its values: each value becomes a
// keyed hash (to count distinct values), a coarse shape and a few probe flags. The same rules as
// the Node SDK and the collector, so all of them describe a request alike.

// jsSpaceChars are JavaScript's \s characters, for use inside a class; jsSpace is \s itself (Go's
// \s is ASCII only).
const (
	jsSpaceChars = `\t\n\v\f\r \x{00a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}`
	jsSpace      = `[` + jsSpaceChars + `]`
)

type paramDesc struct {
	H        string `json:"h"`
	Shape    string `json:"shape"`
	Strong   bool   `json:"strong,omitempty"`
	Boundary string `json:"boundary,omitempty"`
}

type exchangeDesc struct {
	Method        string               `json:"method"`
	Endpoint      string               `json:"endpoint"`
	Item          string               `json:"item,omitempty"`
	Params        map[string]paramDesc `json:"params"`
	RequestBytes  int64                `json:"requestBytes"`
	Status        int                  `json:"status"`
	ResponseBytes int64                `json:"responseBytes"`
	ListLength    *int                 `json:"listLength"`
	PageValue     *float64             `json:"pageValue"`
}

type exchangeInput struct {
	Method              string
	URL                 string
	RequestContentType  string
	RequestBody         string
	RequestBytes        int64
	Status              int
	ResponseContentType string
	ResponseBytes       int64
}

// Framework cache-busters and routing parameters: unique on every request by design.
var ignoredParams = map[string]bool{"_rsc": true, "_": true, "cb": true, "ts": true, "t": true, "_t": true, "v": true, "nocache": true, "__nextDataReq": true, "__nextLocale": true}
var pageKeys = map[string]bool{"page": true, "p": true, "offset": true, "skip": true, "start": true, "cursor": true, "after": true, "from": true}

var (
	digitsRe   = regexp.MustCompile(`^\d+$`)
	intRe      = regexp.MustCompile(`^-?\d+$`)
	zeroRe     = regexp.MustCompile(`^-?0+$`)
	decimalRe  = regexp.MustCompile(`^-?\d*\.\d+$`)
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexRe      = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	idCharsRe  = regexp.MustCompile(`^[a-zA-Z0-9_-]{16,}$`)
	emailSegRe = regexp.MustCompile(`@|%40`)
	emailRe    = regexp.MustCompile(`^[^@` + jsSpaceChars + `]+@[^@` + jsSpaceChars + `]+\.[^@` + jsSpaceChars + `]+$`)
	slugRe     = regexp.MustCompile(`^[a-zA-Z0-9]+(?:[-_.][a-zA-Z0-9]+)+$`)
	wordRe     = regexp.MustCompile(`^[\p{L}\p{N}]+$`)
)

// Probe markers, matched on the value with ASCII letters lower-cased (JavaScript's /i without /u).
var strongRes = []*regexp.Regexp{
	regexp.MustCompile("['\"`]" + jsSpace + `*(?:or|and|union|select|order` + jsSpace + `+by|--|#|;|\))`),
	regexp.MustCompile(`\bunion` + jsSpace + `+(?:all` + jsSpace + `+)?select\b|\bsleep` + jsSpace + `*\(|\bbenchmark` + jsSpace + `*\(|\bwaitfor` + jsSpace + `+delay\b|\bxp_cmdshell\b`),
	regexp.MustCompile(`\.\.[/\\]`),
	regexp.MustCompile(`\$\{[^}]*\}|\{\{[^}]*\}\}|<%(?s:.)*%>`),
	regexp.MustCompile(`<` + jsSpace + `*/?` + jsSpace + `*(?:script|iframe|svg|img)\b|javascript:|\bon(?:error|load)` + jsSpace + `*=`),
	regexp.MustCompile(`%[0-9a-f]{2}`),
	regexp.MustCompile("\x00"),
}

// asciiLower lower-cases A-Z only, keeping every byte offset.
func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; 'A' <= c && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if 'A' <= b[j] && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// idSegment is the `:id` rule: 16+ of [a-z0-9_-] with at least two digits and two letters.
func idSegment(seg string) bool {
	if !idCharsRe.MatchString(seg) {
		return false
	}
	digits, letters := 0, 0
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		switch {
		case '0' <= c && c <= '9':
			digits++
		case ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z'):
			letters++
		}
	}
	return digits >= 2 && letters >= 2
}

// normalizeEndpoint masks id-like path segments: numbers, UUIDs, hex, emails, long opaque tokens.
func normalizeEndpoint(path string) string {
	segs := strings.Split(path, "/")
	for i, seg := range segs {
		switch {
		case digitsRe.MatchString(seg):
			segs[i] = ":n"
		case uuidRe.MatchString(seg):
			segs[i] = ":uuid"
		case hexRe.MatchString(seg):
			segs[i] = ":hex"
		case emailSegRe.MatchString(asciiLower(seg)):
			segs[i] = ":email"
		case idSegment(seg):
			segs[i] = ":id"
		}
	}
	return strings.Join(segs, "/")
}

// splitURL splits like JavaScript's url.split("?"): the path, and the text up to a second "?".
func splitURL(url string) (path, query string, hasQuery bool) {
	parts := strings.SplitN(url, "?", 3)
	if len(parts) == 1 {
		return parts[0], "", false
	}
	return parts[0], parts[1], true
}

func pathOf(url string) string {
	if i := strings.IndexByte(url, '?'); i >= 0 {
		return url[:i]
	}
	return url
}

type pair struct{ k, v string }

// searchParams parses like the WHATWG URLSearchParams constructor: "&"-separated, first "=",
// "+" is a space, bad percent escapes are kept as they are, invalid UTF-8 becomes U+FFFD.
func searchParams(q string) []pair {
	q = strings.TrimPrefix(q, "?")
	var out []pair
	for _, piece := range strings.Split(q, "&") {
		if piece == "" {
			continue
		}
		name, value := piece, ""
		if i := strings.IndexByte(piece, '='); i >= 0 {
			name, value = piece[:i], piece[i+1:]
		}
		out = append(out, pair{formDecode(name), formDecode(value)})
	}
	return out
}

func unhex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func formDecode(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '+' {
			b = append(b, ' ')
			continue
		}
		if c == '%' && i+2 < len(s) {
			hi, ok1 := unhex(s[i+1])
			lo, ok2 := unhex(s[i+2])
			if ok1 && ok2 {
				b = append(b, hi<<4|lo)
				i += 2
				continue
			}
		}
		b = append(b, c)
	}
	return validUTF8(b)
}

// validUTF8 decodes like the WHATWG UTF-8 decoder (replacement per invalid byte).
func validUTF8(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	var sb strings.Builder
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size <= 1 {
			sb.WriteRune(utf8.RuneError)
			b = b[1:]
			continue
		}
		sb.Write(b[:size])
		b = b[size:]
	}
	return sb.String()
}

// privateUrl is a URL as it may leave your server: masked path, parameter names, no values.
func privateUrl(url string) string {
	path, query, _ := splitURL(url)
	var names []string
	seen := map[string]bool{}
	if query != "" {
		for _, p := range searchParams(query) {
			if !seen[p.k] {
				seen[p.k] = true
				names = append(names, p.k)
			}
		}
	}
	out := normalizeEndpoint(path)
	if len(names) > 0 {
		for i, n := range names {
			names[i] = n + "="
		}
		out += "?" + strings.Join(names, "&")
	}
	return out
}

func shapeOf(v string) string {
	switch {
	case v == "":
		return "empty"
	case intRe.MatchString(v):
		return "int"
	case decimalRe.MatchString(v):
		return "decimal"
	case asciiLower(v) == "true" || asciiLower(v) == "false":
		return "bool"
	case uuidRe.MatchString(v):
		return "uuid"
	case hexRe.MatchString(v):
		return "hex"
	case emailRe.MatchString(v):
		return "email"
	case slugRe.MatchString(v):
		return "slug"
	case wordRe.MatchString(v):
		return "word"
	}
	return "text"
}

func strongMarker(v string) bool {
	lv := asciiLower(v)
	for _, re := range strongRes {
		if re.MatchString(lv) {
			return true
		}
	}
	return false
}

func boundaryOf(v string) string {
	if !intRe.MatchString(v) {
		return ""
	}
	if zeroRe.MatchString(v) {
		return "zero"
	}
	if strings.HasPrefix(v, "-") {
		return "neg"
	}
	if len(v) >= 10 {
		return "overflow"
	}
	return ""
}

// jsNumber formats a number like JavaScript's String(n).
func jsNumber(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	case f == 0:
		return "0"
	}
	if a := math.Abs(f); a >= 1e-6 && a < 1e21 {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	s := strconv.FormatFloat(f, 'e', -1, 64) // 1e-07, 1.5e+21
	i := strings.IndexByte(s, 'e')
	mant, exp := s[:i], s[i+1:]
	sign := exp[0]
	digits := strings.TrimLeft(exp[1:], "0")
	if digits == "" {
		digits = "0"
	}
	return mant + "e" + string(sign) + digits
}

// sliceUTF16 cuts s to at most n UTF-16 code units, like JavaScript's slice(0, n); a pair cut in
// half leaves a lone surrogate, which UTF-8 encoding turns into U+FFFD.
func sliceUTF16(s string, n int) string {
	units := 0
	for i, r := range s {
		w := 1
		if r >= 0x10000 {
			w = 2
		}
		if units+w > n {
			if w == 2 && units+1 == n {
				return s[:i] + "�"
			}
			return s[:i]
		}
		units += w
	}
	return s
}

// jsonEntry is one top-level field of a JSON object body, in document order.
type jsonEntry struct {
	key string
	raw json.RawMessage
}

// objectEntries returns the top-level fields of a JSON object, or ok=false when the body isn't a
// JSON object (arrays and scalars give no fields; invalid JSON gives none).
func objectEntries(body []byte) ([]jsonEntry, bool) {
	if !json.Valid(body) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if d, isDelim := tok.(json.Delim); !isDelim || d != '{' {
		return nil, false
	}
	var out []jsonEntry
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, _ := kt.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, false
		}
		out = append(out, jsonEntry{key, raw})
	}
	return out, true
}

// describeExchange describes one request/response; hash must be a keyed hash.
func describeExchange(hash func(string) string, x exchangeInput) *exchangeDesc {
	path, query, _ := splitURL(x.URL)
	params := map[string]paramDesc{}
	var pageValue *float64
	add := func(name, value, shape string, scanned bool) {
		if shape == "" {
			shape = shapeOf(value)
		}
		p := paramDesc{H: hash(name + "=" + value), Shape: shape}
		if scanned {
			p.Strong = strongMarker(value)
			p.Boundary = boundaryOf(value)
		}
		params[name] = p
		bare := strings.ToLower(strings.TrimPrefix(name, "body."))
		if pageKeys[bare] && digitsRe.MatchString(value) {
			if f, err := strconv.ParseFloat(value, 64); err == nil {
				pageValue = &f
			}
		}
	}
	for _, p := range searchParams(query) {
		if !ignoredParams[p.k] {
			add(p.k, p.v, "", true)
		}
	}
	body := x.RequestBody
	ct := strings.ToLower(x.RequestContentType)
	if body != "" {
		switch {
		case strings.Contains(ct, "json"):
			if entries, ok := objectEntries([]byte(body)); ok {
				for _, e := range entries {
					name := "body." + e.key
					raw := bytes.TrimSpace(e.raw)
					if len(raw) == 0 {
						continue
					}
					switch raw[0] {
					case '"':
						var s string
						if json.Unmarshal(raw, &s) == nil {
							add(name, s, "", true)
						}
					case 't', 'f':
						add(name, string(raw), "bool", false)
					case 'n':
						add(name, "null", "empty", false)
					case '{', '[':
						var buf bytes.Buffer
						if json.Compact(&buf, raw) == nil {
							add(name, sliceUTF16(buf.String(), 256), "json", false)
						}
					default:
						if f, err := strconv.ParseFloat(string(raw), 64); err == nil || math.IsInf(f, 0) {
							add(name, jsNumber(f), "", true)
						}
					}
				}
			}
		case strings.Contains(ct, "x-www-form-urlencoded"):
			for _, p := range searchParams(body) {
				add("body."+p.k, p.v, "", true)
			}
		}
	}
	return &exchangeDesc{
		Method:        x.Method,
		Endpoint:      normalizeEndpoint(path),
		Item:          hash("path:" + path),
		Params:        params,
		RequestBytes:  x.RequestBytes,
		Status:        x.Status,
		ResponseBytes: x.ResponseBytes,
		ListLength:    nil,
		PageValue:     pageValue,
	}
}

// isApiLike: requests worth describing (APIs, RSC payloads, JSON, form posts).
func isApiLike(url, responseContentType string, requestBytes int64) bool {
	ct := strings.ToLower(responseContentType)
	return strings.HasPrefix(url, "/api/") || strings.Contains(url, "_rsc=") || strings.Contains(ct, "json") || strings.Contains(ct, "x-component") || requestBytes > 0
}

// isSpeculative: requests the browser or framework issued on speculation (prefetch, prerender).
func isSpeculative(get func(string) (string, bool)) bool {
	if _, ok := get("next-router-prefetch"); ok {
		return true
	}
	purpose, ok := get("sec-purpose")
	if !ok {
		purpose, _ = get("purpose")
	}
	p := asciiLower(purpose)
	return strings.Contains(p, "prefetch") || strings.Contains(p, "prerender")
}
