package reguard

import (
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"

	"reguard.site/reguard/internal/sign"
)

// The visitor's address, as your server can trust it: the same rules as the Node SDK
// (packages/shared/src/address.ts), checked against the conformance vectors.
//
// X-Forwarded-For is a list every proxy appends to, so only its right end can be trusted: anything
// to the left of the last proxy you run was written by the client. ClientIPAuto therefore never
// takes the first entry. In order, it uses:
//  1. your host's own client header when the host is known from the environment (Fly, Vercel,
//     Railway, Netlify, App Engine);
//  2. cf-connecting-ip when the connection comes from Cloudflare's published ranges;
//  3. the X-Forwarded-For chain read right to left from the connecting peer, skipping private,
//     loopback and shared-network addresses (load balancers and proxies inside your network): the
//     first public address is the visitor.
//
// When no public address appears at all, the request came from your own network (server-side
// rendering, health checks, internal services): it is internal and never paced.

// ClientIPMode is how ClientIP finds the visitor's address.
type ClientIPMode string

// The ClientIP modes.
const (
	// ClientIPAuto (the default, also ""): your host's header, Cloudflare's, else X-Forwarded-For
	// read from the right.
	ClientIPAuto ClientIPMode = "auto"
	// ClientIPSocket: the connecting address only (r.RemoteAddr).
	ClientIPSocket ClientIPMode = "socket"
	// ClientIPHeader: the first address in ClientIP.Header (e.g. "CloudFront-Viewer-Address").
	ClientIPHeader ClientIPMode = "header"
	// ClientIPHops: ClientIP.Hops entries left of the peer in X-Forwarded-For (your proxies count).
	ClientIPHops ClientIPMode = "hops"
	// ClientIPProxies: X-Forwarded-For read from the right, skipping ClientIP.Proxies as well.
	ClientIPProxies ClientIPMode = "proxies"
)

// ClientIP says how to find the visitor's address behind your proxies. The zero value is
// ClientIPAuto. Set one of Header, Hops or Proxies (Mode is then implied), Mode alone
// (ClientIPSocket), or Func alone.
type ClientIP struct {
	Mode ClientIPMode
	// Header is a header that carries the visitor's address (ClientIPHeader).
	Header string
	// Hops is how many proxies of yours append to X-Forwarded-For, 1 to 32 (ClientIPHops).
	Hops int
	// Proxies lists your proxies' addresses or ranges, e.g. "35.191.0.0/16" (ClientIPProxies).
	Proxies []string
	// Func returns the visitor's address for a request; Reguard uses the connecting address when
	// it returns something that isn't an address (or panics).
	Func func(*http.Request) string
}

// resolvedAddress is the visitor's address and where it came from.
type resolvedAddress struct {
	// address is normalized (IPv4 dotted, IPv6 compressed); "" when none could be read.
	address string
	// internal: no public address anywhere in the chain (one of your own servers). Never paced.
	internal bool
	// via: "platform:<host>", "cloudflare", "forwarded", "socket", "header", "hops", "proxies", "custom".
	via string
}

// Hosts whose own client header ClientIPAuto trusts once they are detected from the environment.
var platformHeaders = map[string]string{
	"fly":       "fly-client-ip",
	"vercel":    "x-vercel-forwarded-for",
	"railway":   "x-real-ip",
	"netlify":   "x-nf-client-connection-ip",
	"appengine": "x-appengine-user-ip",
}

// detectPlatform is the host, from environment variables it sets for every app ("" when not one
// of the known hosts).
func detectPlatform(getenv func(string) string) string {
	switch {
	case getenv("FLY_APP_NAME") != "":
		return "fly"
	case getenv("VERCEL") != "":
		return "vercel"
	case getenv("RAILWAY_ENVIRONMENT_ID") != "" || getenv("RAILWAY_PROJECT_ID") != "" || getenv("RAILWAY_ENVIRONMENT") != "":
		return "railway"
	case getenv("NETLIFY") != "":
		return "netlify"
	case getenv("GAE_APPLICATION") != "":
		return "appengine"
	}
	return ""
}

var envPlatform = func() string { return detectPlatform(os.Getenv) }

// Cloudflare's published ranges (cloudflare.com/ips-v4, /ips-v6; checked 2026-12-03).
var cloudflareRanges = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
}

// Addresses that are never a visitor's: unspecified, private, shared (carrier-grade NAT), loopback,
// link-local.
var nonPublicRanges = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
	"::/128", "::1/128", "fc00::/7", "fe80::/10",
}

// maxForwarded: at most this many X-Forwarded-For entries are read (from the right).
const maxForwarded = 32

func compileRanges(list []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		if p, ok := parseCIDR(s); ok {
			out = append(out, p)
		}
	}
	return out
}

var (
	nonPublic  = compileRanges(nonPublicRanges)
	cloudflare = compileRanges(cloudflareRanges)
)

// parseIP reads an address (IPv4, IPv6 with or without an IPv4 tail, IPv4-mapped IPv6), without
// ports, brackets or zones.
func parseIP(text string) (netip.Addr, bool) {
	s := sign.TrimJS(text)
	if s == "" {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a, true
}

// as16 is an address in the 16-byte form ranges are compared in (IPv4 as ::ffff:a.b.c.d).
func as16(a netip.Addr) netip.Addr { return netip.AddrFrom16(a.As16()) }

var (
	v4PortRe  = regexp.MustCompile(`^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$`)
	cutPortRe = regexp.MustCompile(`^(.*):\d{1,5}$`)
	bitsRe    = regexp.MustCompile(`^\d{1,3}$`)
)

// normalizeIP takes one address out of a header token: quotes, brackets, ports ("1.2.3.4:80",
// "[::1]:443", "2001:db8::1:46532" as CloudFront sends it) and zone ids removed, then normalized
// (IPv4 dotted with mapped forms unmapped, IPv6 per RFC 5952). "" when the token is not an
// address ("unknown", obfuscated identifiers, garbage).
func normalizeIP(token string) string {
	if token == "" {
		return ""
	}
	s := sign.TrimJS(token)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' && !strings.ContainsAny(s[1:len(s)-1], "\n\r  ") {
		s = s[1 : len(s)-1]
	}
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return ""
		}
		s = s[1:end]
	} else if m := v4PortRe.FindStringSubmatch(s); m != nil {
		s = m[1]
	}
	if zone := strings.IndexByte(s, '%'); zone > 0 {
		s = s[:zone]
	}
	a, ok := parseIP(s)
	if !ok && strings.Contains(s, ":") {
		if m := cutPortRe.FindStringSubmatch(s); m != nil {
			a, ok = parseIP(m[1])
		}
	}
	if !ok {
		return ""
	}
	return a.Unmap().String()
}

// parseCIDR reads "a.b.c.d/n", "v6/n" or a bare address, as a range over 16-byte addresses.
func parseCIDR(text string) (netip.Prefix, bool) {
	parts := strings.Split(sign.TrimJS(text), "/")
	if len(parts) > 2 || parts[0] == "" {
		return netip.Prefix{}, false
	}
	a, ok := parseIP(parts[0])
	if !ok {
		return netip.Prefix{}, false
	}
	v4 := a.Is4()
	max := 128
	if v4 {
		max = 32
	}
	n := max
	if len(parts) == 2 {
		if !bitsRe.MatchString(parts[1]) {
			return netip.Prefix{}, false
		}
		n, _ = strconv.Atoi(parts[1])
		if n > max {
			return netip.Prefix{}, false
		}
	}
	if v4 {
		n += 96
	}
	return netip.PrefixFrom(as16(a), n), true
}

func inRanges(a netip.Addr, ranges []netip.Prefix) bool {
	b := as16(a)
	for _, p := range ranges {
		if p.Contains(b) {
			return true
		}
	}
	return false
}

// isPublicIP: a visitor's address could be this one (not private, shared, loopback, link-local
// or unspecified).
func isPublicIP(address string) bool {
	a, ok := parseIP(address)
	return ok && !inRanges(a, nonPublic)
}

// addressRequest is what resolution reads from a request.
type addressRequest struct {
	// peer is the connecting address; "" when unknown.
	peer string
	// header returns a request header (several values joined with ", ") and whether it was sent.
	header func(name string) (string, bool)
}

// chainOf is the X-Forwarded-For entries (the last maxForwarded, as sent; they may hold junk),
// then the peer.
func chainOf(req addressRequest) []string {
	xff, _ := req.header("x-forwarded-for")
	var entries []string
	for _, s := range strings.Split(xff, ",") {
		if s = sign.TrimJS(s); s != "" {
			entries = append(entries, s)
		}
	}
	if len(entries) > maxForwarded {
		entries = entries[len(entries)-maxForwarded:]
	}
	return append(entries, req.peer)
}

func addressResult(address, via string) resolvedAddress {
	return resolvedAddress{address: address, internal: !isPublicIP(address), via: via}
}

// walk goes right to left from the peer, skipping trusted hops; the first other address is the
// visitor.
func walk(req addressRequest, trusted []netip.Prefix, via string) resolvedAddress {
	chain := chainOf(req)
	last := ""
	for i := len(chain) - 1; i >= 0; i-- {
		ip := normalizeIP(chain[i])
		if ip == "" {
			continue
		}
		if last == "" {
			last = ip
		}
		a, _ := parseIP(ip)
		if inRanges(a, nonPublic) || inRanges(a, trusted) {
			continue
		}
		v := via
		if i == len(chain)-1 {
			v = "socket"
		}
		return resolvedAddress{address: ip, internal: false, via: v}
	}
	// Nothing public: one of your own machines, keyed by the nearest address (normally the peer).
	return resolvedAddress{address: last, internal: true, via: "socket"}
}

// clientIPConfig is a checked ClientIP.
type clientIPConfig struct {
	mode    ClientIPMode
	header  string
	hops    int
	proxies []netip.Prefix
	raw     []string
	fn      func(*http.Request) string
}

func firstOf(v string) string { return strings.SplitN(v, ",", 2)[0] }

// resolveClientAddress is the visitor's address under mode. platform is the host detected from
// the environment ("" for none), passed in so the result never depends on hidden state.
func resolveClientAddress(req addressRequest, mode clientIPConfig, platform string) resolvedAddress {
	peer := normalizeIP(req.peer)
	switch mode.mode {
	case ClientIPSocket:
		return addressResult(peer, "socket")
	case ClientIPHeader:
		v, _ := req.header(strings.ToLower(mode.header))
		if ip := normalizeIP(firstOf(v)); ip != "" {
			return addressResult(ip, "header")
		}
		return addressResult(peer, "socket")
	case ClientIPHops:
		var chain []string
		for _, t := range chainOf(req) {
			if ip := normalizeIP(t); ip != "" {
				chain = append(chain, ip)
			}
		}
		if len(chain) == 0 {
			return addressResult("", "socket")
		}
		at := len(chain) - 1 - mode.hops
		if at < 0 {
			at = 0
		}
		via := "hops"
		if at == len(chain)-1 {
			via = "socket"
		}
		return addressResult(chain[at], via)
	case ClientIPProxies:
		return walk(req, mode.proxies, "proxies")
	}
	if platform != "" {
		v, _ := req.header(platformHeaders[platform])
		if ip := normalizeIP(firstOf(v)); ip != "" {
			return addressResult(ip, "platform:"+platform)
		}
	}
	if a, ok := parseIP(peer); ok && peer != "" && inRanges(a, cloudflare) {
		v, _ := req.header("cf-connecting-ip")
		if ip := normalizeIP(v); ip != "" {
			return addressResult(ip, "cloudflare")
		}
	}
	return walk(req, nil, "forwarded")
}

// peerOf is the connecting address: r.RemoteAddr without its port.
func peerOf(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

var headerNameRe = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

// checkClientIP checks ClientIP the way the Node SDK checks clientIp: every problem is reported
// as the option "ClientIP".
func checkClientIP(c ClientIP) (clientIPConfig, error) {
	bad := func(detail string) (clientIPConfig, error) {
		return clientIPConfig{}, configErr("ClientIP", CodeInvalidValue, detail)
	}
	if c.Func != nil {
		if c.Mode != "" || c.Header != "" || c.Hops != 0 || c.Proxies != nil {
			return bad("sets Func with other fields: set Func alone")
		}
		return clientIPConfig{mode: "custom", fn: c.Func}, nil
	}
	set := 0
	implied := ClientIPMode("")
	if c.Header != "" {
		set++
		implied = ClientIPHeader
	}
	if c.Hops != 0 {
		set++
		implied = ClientIPHops
	}
	if c.Proxies != nil {
		set++
		implied = ClientIPProxies
	}
	if set > 1 {
		return bad("must set exactly one of Header, Proxies or Hops")
	}
	mode := c.Mode
	if mode == "" {
		mode = implied
		if mode == "" {
			mode = ClientIPAuto
		}
	}
	switch mode {
	case ClientIPAuto, ClientIPSocket:
		if set > 0 {
			return bad(`sets Header, Proxies or Hops with Mode "` + string(mode) + `"`)
		}
		return clientIPConfig{mode: mode}, nil
	case ClientIPHeader, ClientIPHops, ClientIPProxies:
		if set == 1 && implied != mode {
			return bad(`Mode "` + string(mode) + `" doesn't match the field that is set`)
		}
	default:
		return bad(`Mode must be ClientIPAuto, ClientIPSocket, ClientIPHeader, ClientIPHops or ClientIPProxies (got "` + string(mode) + `")`)
	}
	switch mode {
	case ClientIPHeader:
		if !headerNameRe.MatchString(c.Header) {
			return bad("Header must be a header name")
		}
		return clientIPConfig{mode: mode, header: c.Header}, nil
	case ClientIPHops:
		if c.Hops < 1 || c.Hops > maxForwarded {
			return bad("Hops must be a whole number from 1 to " + strconv.Itoa(maxForwarded))
		}
		return clientIPConfig{mode: mode, hops: c.Hops}, nil
	}
	if len(c.Proxies) == 0 {
		return bad("Proxies must be a non-empty list of addresses or ranges")
	}
	out := clientIPConfig{mode: mode, raw: append([]string(nil), c.Proxies...)}
	for _, p := range c.Proxies {
		cidr, ok := parseCIDR(p)
		if !ok {
			return bad("Proxies has an entry that is not an address or range: " + strconv.Quote(p))
		}
		out.proxies = append(out.proxies, cidr)
	}
	return out, nil
}

// describe is the mode for log lines, in the Node SDK's notation.
func (c clientIPConfig) describe() string {
	switch c.mode {
	case "custom":
		return "custom"
	case ClientIPHeader:
		return `{"header":` + strconv.Quote(c.header) + `}`
	case ClientIPHops:
		return `{"hops":` + strconv.Itoa(c.hops) + `}`
	case ClientIPProxies:
		q := make([]string, len(c.raw))
		for i, p := range c.raw {
			q[i] = strconv.Quote(p)
		}
		return `{"proxies":[` + strings.Join(q, ",") + `]}`
	}
	return `"` + string(c.mode) + `"`
}
