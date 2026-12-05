package reguard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Never passed to Reguard: connection-level headers, and the visitor's credentials for your site.
// (Accept-Encoding is set apart: see proxy.)
var notForwarded = map[string]bool{
	"connection": true, "keep-alive": true, "proxy-authenticate": true, "proxy-authorization": true,
	"te": true, "trailer": true, "transfer-encoding": true, "upgrade": true, "host": true,
	"content-length": true, "expect": true, "accept-encoding": true, "cookie": true, "authorization": true,
}

// Stripped from Reguard's answers (Set-Cookie is passed on separately, every one of them), except
// Content-Encoding and Content-Length when the body is passed on as Reguard sent it (see proxy).
var stripFromResponse = map[string]bool{
	"content-encoding": true, "content-length": true, "transfer-encoding": true,
	"connection": true, "keep-alive": true, "set-cookie": true,
}

// Headers that carry the visitor's address or where it is (set by proxies, CDNs and hosts in front
// of your server): never passed to Reguard. The address goes as a keyed hash in x-reguard-visitor.
var addressHeaderRe = regexp.MustCompile(`^(?:x-forwarded-for|forwarded|x-real-ip|x-original-forwarded-for|x-envoy-external-address|x-nf-client-connection-ip|x-vercel-forwarded-for|x-vercel-proxied-for|fly-client-ip)$|client-?ip|connecting-ip|^cf-ip|^cf-(?:region|metro|postal|timezone)|^x-vercel-ip-|^cloudfront-viewer-|^x-appengine-(?:user-ip|city|country|region)`)

// sidCookieRe: a session id Reguard's script could have set.
var sidCookieRe = regexp.MustCompile(`^[\w-]{1,64}$`)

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
// the visitor's signed keyed hash (of the resolved address, never one a client wrote).
func (rg *Reguard) headersForReguard(r *http.Request, addr resolvedAddress) http.Header {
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
	out.Set("X-Reguard-Visitor", visitorHeader(rg.secret, addr.address, rg.collect.Addresses))
	return out
}

// upstreamURL is where a /_s/* request goes: the decoded path (the one judged to be Reguard's)
// with the original query, on the collector.
func (rg *Reguard) upstreamURL(p canonical, target string) string {
	query := ""
	if i := strings.IndexByte(target, '?'); i >= 0 {
		query = target[i:]
	}
	if u, err := url.Parse(rg.collector + p.decoded + query); err == nil {
		return u.String()
	}
	// A decoded path no URL parser takes as it is (a stray "%", control characters): escape it.
	u, err := url.Parse(rg.collector)
	if err != nil {
		return rg.collector + p.decoded
	}
	u.Path = strings.TrimSuffix(u.Path, "/") + p.decoded
	u.RawPath = ""
	if query != "" {
		u.RawQuery = query[1:]
	}
	return u.String()
}

// proxyFailed reports a failure to pass /_s/* on: to OnError, and logged once until it works again.
func (rg *Reguard) proxyFailed(err error) {
	rg.onError(err)
	if rg.proxyFailing.CompareAndSwap(false, true) {
		rg.log.warn(fmt.Sprintf("couldn't pass /_s/* to Reguard (%v): pages load without Reguard's script until it answers", err))
	}
}

// proxy serves /_s/* (the browser script and its reports) by passing it to Reguard, so the script
// is first-party on your domain. Only Reguard's own _s cookie is passed on, never yours. The
// browser's Accept-Encoding goes along, so the script comes back compressed for the browser and
// goes to it as it came. Each call is limited by Options.Timeout.
func (rg *Reguard) proxy(w http.ResponseWriter, r *http.Request, p canonical, target string, addr resolvedAddress) {
	var body io.Reader
	var size int64
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Body != nil {
		b, err := io.ReadAll(io.LimitReader(r.Body, proxyBodyLimit+1))
		if err != nil {
			if r.Context().Err() == nil {
				rg.onError(err)
			}
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if len(b) > proxyBodyLimit {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		body, size = bytes.NewReader(b), int64(len(b))
	}
	ctx, cancel := context.WithTimeout(r.Context(), rg.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, r.Method, rg.upstreamURL(p, target), body)
	if err != nil {
		rg.onError(err)
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	req.Header = rg.headersForReguard(r, addr)
	// Set explicitly, the browser's Accept-Encoding makes Go's Transport hand the answer over as it
	// came: it decompresses only what it asked for itself. Without one, it asks for gzip and
	// decompresses, which a browser that sent none needs anyway.
	encoded := false
	if ae := headerValue(r, "accept-encoding"); strings.TrimSpace(ae) != "" && validHeaderValue(ae) {
		req.Header.Set("Accept-Encoding", ae)
		encoded = true
	}
	req.ContentLength = size
	res, err := rg.client.Do(req)
	if err != nil {
		if r.Context().Err() == nil {
			if errors.Is(err, context.DeadlineExceeded) {
				err = fmt.Errorf("no answer within %v: %w", rg.timeout, err)
			}
			rg.proxyFailed(err)
		}
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer res.Body.Close()
	if rg.proxyFailing.CompareAndSwap(true, false) {
		rg.log.info("passing /_s/* to Reguard again")
	}
	// raw: the body is exactly what Reguard sent, so its Content-Encoding and Content-Length still
	// describe it and go along with it.
	raw := encoded && !res.Uncompressed
	h := w.Header()
	for name, vals := range res.Header {
		k := strings.ToLower(name)
		if stripFromResponse[k] && !(raw && (k == "content-encoding" || k == "content-length")) {
			continue
		}
		h[name] = vals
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
				rg.proxyFailed(readErr)
			}
			panic(http.ErrAbortHandler) // cut the response off rather than end it as if complete
		}
	}
}
