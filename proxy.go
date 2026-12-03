package reguard

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Never passed to Reguard: connection-level headers, and the visitor's credentials for your site.
var notForwarded = map[string]bool{
	"connection": true, "keep-alive": true, "proxy-authenticate": true, "proxy-authorization": true,
	"te": true, "trailer": true, "transfer-encoding": true, "upgrade": true, "host": true,
	"content-length": true, "expect": true, "accept-encoding": true, "cookie": true, "authorization": true,
}

// Stripped from Reguard's answers (Set-Cookie is passed on separately, every one of them).
var stripFromResponse = map[string]bool{
	"content-encoding": true, "content-length": true, "transfer-encoding": true,
	"connection": true, "keep-alive": true, "set-cookie": true,
}

// Headers that carry the visitor's address or where it is (set by proxies, CDNs and hosts in front
// of your server): never passed to Reguard. The address goes as a keyed hash in x-reguard-visitor.
var addressHeaderRe = regexp.MustCompile(`^(?:x-forwarded-for|forwarded|x-real-ip|x-original-forwarded-for|x-envoy-external-address|x-nf-client-connection-ip|x-vercel-forwarded-for|x-vercel-proxied-for)$|client-?ip|connecting-ip|^cf-ip|^cf-(?:region|metro|postal|timezone)|^x-vercel-ip-|^cloudfront-viewer-|^x-appengine-(?:user-ip|city|country|region)`)

// proxyBodyLimit caps what the browser script may send through your server.
const proxyBodyLimit = 1 << 20

var defaultPorts = map[string]string{"http": "80", "https": "443", "ws": "80", "wss": "443", "ftp": "21"}

// refererOrigin cuts a Referer to its origin: the page's own address never leaves your server.
func refererOrigin(v string) string {
	u, err := url.Parse(strings.TrimSpace(v))
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	def, special := defaultPorts[scheme]
	if !special {
		return "" // an opaque origin ("null")
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port := u.Port(); port != "" && port != def {
		host += ":" + port
	}
	return scheme + "://" + host + "/"
}

func validHeaderValue(v string) bool {
	for i := 0; i < len(v); i++ {
		if c := v[i]; (c < 0x20 && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

// headersForReguard are the request headers Reguard may see on /_s/*: no credentials, no address
// headers, no x-reguard-* from outside; only Reguard's own session cookie, the signed site tag and
// the visitor's signed keyed hash.
func (rg *Reguard) headersForReguard(r *http.Request) http.Header {
	out := http.Header{}
	for name, vals := range r.Header {
		k := strings.ToLower(name)
		if notForwarded[k] || strings.HasPrefix(k, ":") || strings.HasPrefix(k, "x-reguard-") || k == "referer" || addressHeaderRe.MatchString(k) {
			continue
		}
		v := strings.Join(vals, ", ")
		if !validHeaderValue(v) {
			continue // a value that can't be sent on: leave it out rather than fail the request
		}
		out[http.CanonicalHeaderKey(k)] = []string{v}
	}
	if ref, ok := header(r, "referer"); ok {
		if origin := refererOrigin(ref); origin != "" {
			out.Set("Referer", origin)
		}
	}
	if sid, ok := cookieValue(cookieHeader(r), sessionCookie); ok && sidCookieRe.MatchString(sid) {
		out.Set("Cookie", sessionCookie+"="+sid)
	}
	if _, ok := out["User-Agent"]; !ok {
		out["User-Agent"] = []string{""} // the visitor sent none: send none (not Go's own)
	}
	out.Set("X-Reguard-Site", rg.siteTag)
	out.Set("X-Reguard-Visitor", visitorHeader(rg.secret, addressOf(r), rg.collect.Addresses))
	return out
}

// proxy serves /_s/* (the browser script and its reports) by passing it to Reguard, so the script
// is first-party on your domain. Only Reguard's own _s cookie is passed on, never yours.
func (rg *Reguard) proxy(w http.ResponseWriter, r *http.Request, target string) {
	var body io.Reader
	var size int64
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Body != nil {
		b, err := io.ReadAll(io.LimitReader(r.Body, proxyBodyLimit+1))
		if err != nil {
			rg.onError(err)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if len(b) > proxyBodyLimit {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		body, size = bytes.NewReader(b), int64(len(b))
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, rg.collector+target, body)
	if err != nil {
		rg.onError(err)
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	req.Header = rg.headersForReguard(r)
	req.ContentLength = size
	res, err := rg.client.Do(req)
	if err != nil {
		if r.Context().Err() == nil {
			rg.onError(err)
		}
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer res.Body.Close()
	h := w.Header()
	for name, vals := range res.Header {
		if !stripFromResponse[strings.ToLower(name)] {
			h[name] = vals
		}
	}
	if cookies := res.Header.Values("Set-Cookie"); len(cookies) > 0 {
		h["Set-Cookie"] = cookies
	}
	w.WriteHeader(res.StatusCode)
	if r.Method == http.MethodHead {
		return
	}
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, readErr := res.Body.Read(buf)
		if n > 0 {
			if _, err := w.Write(buf[:n]); err != nil {
				return // the visitor went away
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if readErr == io.EOF {
			return
		}
		if readErr != nil {
			if r.Context().Err() == nil {
				rg.onError(readErr)
			}
			panic(http.ErrAbortHandler) // cut the response off rather than end it as if complete
		}
	}
}
