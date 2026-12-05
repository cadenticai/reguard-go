package reguard

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// Request paths for matching rules (Require, Allow, Collect.Skip, Ignore, source-map denial): the
// same rules as the Node SDK (packages/shared/src/paths.ts).
//
// Routers match different forms of the same path: some the raw path, Go's ServeMux, chi and most
// others the decoded one, static file servers a decoded and cleaned one. A rule checked against
// only one form can be walked around with the other (/%61pi/items reaches /api/items;
// /app.js%2Emap is served as /app.js.map). So every rule sees both:
//   - raw: the path as sent, without query or fragment (absolute-form targets cut to their path);
//   - decoded: percent-decoded once, a backslash read as "/" (as URL parsers read it), "//"
//     collapsed and "." / ".." segments resolved.
//
// Protections (Require, Collect.Skip, Ignore, source maps) apply when either form matches, and
// ignore case (protectionMatcher: routers that match paths case-insensitively serve /API/x as
// /api/x); exemptions (Block.Allow) only when both forms match exactly. Summaries keep the raw
// target.

type canonical struct {
	raw     string
	decoded string
}

var absoluteFormRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://[^/?#]*`)

// canonicalPath gives both forms of a request target (RequestURI).
func canonicalPath(target string) canonical {
	t := target
	if t == "" {
		t = "/"
	}
	if m := absoluteFormRe.FindString(t); m != "" {
		t = t[len(m):]
		if t == "" {
			t = "/"
		}
	}
	raw := t
	if i := strings.IndexAny(t, "?#"); i >= 0 {
		raw = t[:i]
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	return canonical{raw: raw, decoded: normalizeSegments(strings.ReplaceAll(decodeOnce(raw), "\\", "/"))}
}

// decodeOnce percent-decodes once, like JavaScript's decodeURIComponent. When the path holds a
// malformed escape or the bytes aren't UTF-8 (decodeURIComponent would throw), only escapes of
// ASCII characters (%00-%7F) are decoded and the rest stay as they are.
func decodeOnce(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	if out, ok := decodeURIComponent(s); ok {
		return out
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && s[i+1] >= '0' && s[i+1] <= '7' {
			if hi, ok1 := unhex(s[i+1]); ok1 {
				if lo, ok2 := unhex(s[i+2]); ok2 {
					b.WriteByte(hi<<4 | lo)
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// decodeURIComponent decodes every escape; false where JavaScript throws a URIError (an escape
// without two hex digits, or escaped bytes that aren't one valid UTF-8 sequence each).
func decodeURIComponent(s string) (string, bool) {
	hexAt := func(i int) (byte, bool) {
		if i+2 >= len(s) || s[i] != '%' {
			return 0, false
		}
		hi, ok1 := unhex(s[i+1])
		lo, ok2 := unhex(s[i+2])
		return hi<<4 | lo, ok1 && ok2
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		if s[i] != '%' {
			out = append(out, s[i])
			i++
			continue
		}
		b, ok := hexAt(i)
		if !ok {
			return "", false
		}
		i += 3
		if b < 0x80 {
			out = append(out, b)
			continue
		}
		n := 0
		switch {
		case b&0xe0 == 0xc0:
			n = 2
		case b&0xf0 == 0xe0:
			n = 3
		case b&0xf8 == 0xf0:
			n = 4
		default:
			return "", false // a continuation byte or 11111xxx can't start a sequence
		}
		seq := []byte{b}
		for j := 1; j < n; j++ {
			c, ok := hexAt(i)
			if !ok || c&0xc0 != 0x80 {
				return "", false
			}
			seq = append(seq, c)
			i += 3
		}
		if !utf8.Valid(seq) {
			return "", false // overlong, a surrogate or past U+10FFFF
		}
		out = append(out, seq...)
	}
	return string(out), true
}

// normalizeSegments collapses "//", then resolves "." and ".." (RFC 3986 section 5.2.4); it never
// climbs above "/".
func normalizeSegments(path string) string {
	collapsed := multiSlashRe.ReplaceAllString(path, "/")
	segs := strings.Split(collapsed, "/")
	out := make([]string, 0, len(segs))
	for i := 1; i < len(segs); i++ {
		s := segs[i]
		last := i == len(segs)-1
		switch s {
		case ".":
			if last {
				out = append(out, "")
			}
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			if last {
				out = append(out, "")
			}
		default:
			out = append(out, s)
		}
	}
	return "/" + strings.Join(out, "/")
}

var multiSlashRe = regexp.MustCompile(`/{2,}`)

// matchesEither: a protection (Require, source maps, Collect.Skip, Ignore) applies when either
// form matches; build its matcher with protectionMatcher, which ignores case.
func matchesEither(matcher func(string) bool, p canonical) bool {
	return matcher(p.raw) || matcher(p.decoded)
}

// matchesBoth: an exemption (Block.Allow) applies only when both forms match.
func matchesBoth(matcher func(string) bool, p canonical) bool {
	return matcher(p.raw) && matcher(p.decoded)
}

// isSourceMapPath: a source map request (*.map), in either form.
func isSourceMapPath(p canonical) bool {
	return strings.HasSuffix(asciiLower(p.raw), ".map") || strings.HasSuffix(asciiLower(p.decoded), ".map")
}

// isReguardPath: Reguard's own paths (the script and its reports), judged on the decoded path.
func isReguardPath(path string) bool { return path == "/_s" || strings.HasPrefix(path, "/_s/") }
