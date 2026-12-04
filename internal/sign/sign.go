// Package sign holds what reguard and reguardtest both need to sign and read: keyed hashes, site
// keys, verdict tokens and webhook signatures, byte for byte as the Node SDK makes them.
package sign

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"regexp"
	"strconv"
	"strings"
)

// MAC is HMAC-SHA256 of s, keyed with secret.
func MAC(secret, s string) []byte {
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte(s))
	return h.Sum(nil)
}

// B64 is base64url without padding.
func B64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Token signs a verdict payload (JSON text) like the collector does: v1.<payload>.<signature>.
func Token(secret string, payload []byte) string {
	body := B64(payload)
	return "v1." + body + "." + B64(MAC(secret, "v1."+body))
}

// IsJSSpace reports whether r is white space to JavaScript's trim() and \s.
func IsJSSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

// TrimJS trims like JavaScript's String.prototype.trim.
func TrimJS(s string) string { return strings.TrimFunc(s, IsJSSpace) }

// SiteKey is a site key read apart: rgk.<site>.v<version>.<secret>. Bare secrets (keys from
// before v0.4) have no site.
type SiteKey struct {
	Site    string
	Version int
	Secret  string
}

var (
	wordDash   = regexp.MustCompile(`^[\w-]+$`)
	keyVersion = regexp.MustCompile(`^v(\d+)$`)
)

// ParseSiteKey reads a site key; nil when the value isn't one.
func ParseSiteKey(key string) *SiteKey {
	k := TrimJS(key)
	if k == "" {
		return nil
	}
	if !strings.HasPrefix(k, "rgk.") {
		if wordDash.MatchString(k) {
			return &SiteKey{Secret: k}
		}
		return nil
	}
	parts := strings.Split(k, ".")
	if len(parts) < 4 {
		return nil
	}
	secret := parts[len(parts)-1]
	version := keyVersion.FindStringSubmatch(parts[len(parts)-2])
	site := strings.Join(parts[1:len(parts)-2], ".")
	if version == nil || site == "" || !wordDash.MatchString(secret) {
		return nil
	}
	n, err := strconv.Atoi(version[1])
	if err != nil {
		return nil
	}
	return &SiteKey{Site: site, Version: n, Secret: secret}
}

// Claim is one claim, as the strings that go into a payload.
type Claim struct{ Rule, Label, Stage string }

// VerdictTTL is how long the collector signs verdicts for, in milliseconds.
const VerdictTTL = 10 * 60_000

// Payload renders a verdict payload with its keys in the collector's order, as JSON.stringify
// writes it: {"v":1,"sid":…,"site":…,"outcome":…,"claims":[{"rule","label","stage"}],"exp":…},
// then "vid" (collector 0.9) when vid isn't "".
func Payload(sid, site, outcome string, claims []Claim, exp int64, vid string) []byte {
	var b strings.Builder
	b.WriteString(`{"v":1,"sid":`)
	b.WriteString(JSONString(sid))
	b.WriteString(`,"site":`)
	b.WriteString(JSONString(site))
	b.WriteString(`,"outcome":`)
	b.WriteString(JSONString(outcome))
	b.WriteString(`,"claims":[`)
	for i, c := range claims {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"rule":`)
		b.WriteString(JSONString(c.Rule))
		b.WriteString(`,"label":`)
		b.WriteString(JSONString(c.Label))
		b.WriteString(`,"stage":`)
		b.WriteString(JSONString(c.Stage))
		b.WriteByte('}')
	}
	b.WriteString(`],"exp":`)
	b.WriteString(strconv.FormatInt(exp, 10))
	if vid != "" {
		b.WriteString(`,"vid":`)
		b.WriteString(JSONString(vid))
	}
	b.WriteByte('}')
	return []byte(b.String())
}

// TestCookie is a Cookie header value carrying a verdict signed with secret for site: outcome
// "review" with claims, else "insufficient_evidence", valid for VerdictTTL from issuedAtMs, for
// the visitor vid ("" for none).
func TestCookie(secret, site, sid string, claims []Claim, issuedAtMs int64, vid string) string {
	outcome := "insufficient_evidence"
	if len(claims) > 0 {
		outcome = "review"
	}
	token := Token(secret, Payload(sid, site, outcome, claims, issuedAtMs+VerdictTTL, vid))
	return "_s=" + sid + "; _sv=" + token
}

// WebhookMAC is what a webhook delivery is signed with: HMAC-SHA256 keyed with secret, over the
// timestamp t in decimal, a dot, and the raw body. The Reguard-Signature header carries it in hex.
func WebhookMAC(secret string, t int64, payload []byte) []byte {
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte(strconv.FormatInt(t, 10) + "."))
	h.Write(payload)
	return h.Sum(nil)
}

const hexDigits = "0123456789abcdef"

// JSONString quotes s as JSON.stringify does (no HTML escaping; U+2028 and U+2029 kept as they
// are). Bytes that aren't UTF-8 become U+FFFD, as a JavaScript string can't hold them.
func JSONString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				b.WriteString(`\u00`)
				b.WriteByte(hexDigits[r>>4])
				b.WriteByte(hexDigits[r&0xf])
				continue
			}
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
