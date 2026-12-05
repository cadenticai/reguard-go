package reguard

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// Reverse-engineering and extraction tools, recognized from the requests they send: the same list
// and rules as the Node SDK and the collector. Evidence only: user agents are trivially spoofed.

type toolMatch struct {
	Family string `json:"family"`
	Tool   string `json:"tool"`
}

// Families a site normally wants: recognized so they are left alone, never flagged.
var benignFamilies = map[string]bool{"search_bot": true, "monitor": true}

type toolRule struct {
	re     *regexp.Regexp
	family string
	tool   string
}

// Matched against the user agent with ASCII letters lower-cased (JavaScript's /i without /u).
// Order matters: specific tools before the generic library patterns they are built on.
var toolRules = []toolRule{
	{regexp.MustCompile(`fuzz faster u fool`), "scanner", "ffuf"},
	{regexp.MustCompile(`^feroxbuster/`), "scanner", "feroxbuster"},
	{regexp.MustCompile(`^gobuster/`), "scanner", "gobuster"},
	{regexp.MustCompile(`\bnikto\b`), "scanner", "nikto"},
	{regexp.MustCompile(`^sqlmap/`), "scanner", "sqlmap"},
	{regexp.MustCompile(`wpscan`), "scanner", "wpscan"},
	{regexp.MustCompile(`nuclei`), "scanner", "nuclei"},
	{regexp.MustCompile(`dirbuster|\bdirb\b|wfuzz|\bdirsearch\b`), "scanner", "dirbuster"},
	{regexp.MustCompile(`xnlinkfinder`), "scanner", "xnlinkfinder"},
	{regexp.MustCompile(`zgrab|masscan|nmap scripting engine|nessus|qualys|acunetix|netsparker|burp ?suite|owasp ?zap|zaproxy|arachni|w3af|whatweb|wappalyzer`), "scanner", "scanner"},
	{regexp.MustCompile(`httrack`), "cloner", "httrack"},
	{regexp.MustCompile(`^wget/`), "cloner", "wget"},
	{regexp.MustCompile(`website ?(?:copier|downloader|ripper)|sitesucker|webcopy|teleport ?pro|offline ?explorer|webzip|pagenest`), "cloner", "site-copier"},
	{regexp.MustCompile(`katana`), "crawler", "katana"},
	{regexp.MustCompile(`gospider`), "crawler", "gospider"},
	{regexp.MustCompile(`hakrawler`), "crawler", "hakrawler"},
	{regexp.MustCompile(`colly`), "crawler", "colly"},
	{regexp.MustCompile(`^scrapy/`), "crawler", "scrapy"},
	{regexp.MustCompile(`crawl4ai`), "crawler", "crawl4ai"},
	{regexp.MustCompile(`firecrawl`), "ai_crawler", "firecrawl"},
	{regexp.MustCompile(`gptbot|chatgpt-user|oai-searchbot|claudebot|claude-user|claude-searchbot|anthropic-ai|perplexitybot|perplexity-user|\bccbot\b|bytespider|amazonbot|meta-external(?:agent|fetcher)|applebot-extended|cohere-ai|diffbot|youbot|imagesiftbot|timpibot|omgili|ai2bot|duckassistbot|mistralai-user|novaact`), "ai_crawler", "ai-crawler"},
	{regexp.MustCompile(`googlebot|google-inspectiontool|bingbot|duckduckbot|baiduspider|yandex(?:bot)?/|applebot/|slurp|slackbot|twitterbot|facebookexternalhit|linkedinbot|discordbot|telegrambot|whatsapp|pinterestbot|embedly|redditbot|skypeuripreview|iframely|ahrefsbot|mj12bot|dotbot|petalbot|seznambot|qwantify|mojeek|coccocbot|yeti/|naverbot`), "search_bot", "search-or-preview-bot"},
	{regexp.MustCompile(`uptimerobot|pingdom|statuscake|datadog|newrelic|site24x7|better ?uptime|betterstack|checkly|freshping|hetrixtools|uptime-kuma`), "monitor", "uptime-monitor"},
	{regexp.MustCompile(`screaming frog|sitebulb|deepcrawl|lumar|ahrefs(?:site)?audit|semrush|w3c_validator|w3c-checklink|ia_archiver|archive\.org_bot`), "monitor", "site-audit"},
	{regexp.MustCompile(`\bsentry/|rollbar|bugsnag|raygun|trackjs|honeybadger`), "monitor", "error-tracker"},
	{regexp.MustCompile(`headlesschrome`), "headless_browser", "headless-chrome"},
	{regexp.MustCompile(`^(?:python-requests|python-urllib|python-httpx|aiohttp|httpx|curl/|go-http-client|okhttp|java/|apache-httpclient|libwww-perl|lwp::|ruby|faraday|node-fetch|undici|axios|got \(|node$|deno/|bun/|guzzlehttp|restsharp|postmanruntime|insomnia|k6/|hey/|apachebench|wrk|httpie)`), "http_library", "http-library"},
}

// toolOf names the tool a user agent belongs to, if any. An empty user agent counts as a bare
// HTTP client.
func toolOf(userAgent string) *toolMatch {
	ua := strings.TrimSpace(userAgent)
	if ua == "" {
		return &toolMatch{Family: "http_library", Tool: "no-user-agent"}
	}
	lower := asciiLower(ua)
	for _, t := range toolRules {
		if t.re.MatchString(lower) {
			return &toolMatch{Family: t.family, Tool: t.tool}
		}
	}
	return nil
}

type browserHeaders struct {
	UserAgent      string
	AcceptLanguage string
	Accept         string
	SecFetchMode   string
	// SecFetchDest is read only by presentsAsBrowser.
	SecFetchDest string
	SecChUa      string
	// Secure: whether the request reached a secure origin; nil when nothing says.
	Secure *bool
}

// requestBrowserHeaders are the headers of r that say whether it behaves like a browser, with
// secure as secureRequest gives it (nil assumes a secure origin).
func requestBrowserHeaders(r *http.Request, secure *bool) browserHeaders {
	return browserHeaders{
		UserAgent:      headerValue(r, "user-agent"),
		AcceptLanguage: headerValue(r, "accept-language"),
		Accept:         headerValue(r, "accept"),
		SecFetchMode:   headerValue(r, "sec-fetch-mode"),
		SecFetchDest:   headerValue(r, "sec-fetch-dest"),
		SecChUa:        headerValue(r, "sec-ch-ua"),
		Secure:         secure,
	}
}

var (
	mozillaRe       = regexp.MustCompile(`^Mozilla/5\.0 \(`)
	chromeRe        = regexp.MustCompile(`(?:Chrome|CriOS)/(\d+)`)
	firefoxRe       = regexp.MustCompile(`(?:Firefox|FxiOS)/(\d+)`)
	safariRe        = regexp.MustCompile(`Version/(\d+)[.\d]* (?:Mobile/\w+ )?Safari/`)
	chromiumHintRe  = regexp.MustCompile(`"Chromium";` + jsSpace + `*v="(\d+)"`)
	headlessHintRe  = regexp.MustCompile(`"HeadlessChrome"`)
	headlessAgentRe = regexp.MustCompile(`HeadlessChrome`)
)

func number(s string) float64 {
	f, _ := strconv.ParseFloat(s, 64)
	return f
}

// browserIncoherence lists ways a request claiming to be a browser does not behave like one.
func browserIncoherence(h browserHeaders) []string {
	ua := h.UserAgent
	if !mozillaRe.MatchString(ua) || toolOf(ua) != nil {
		return []string{}
	}
	reasons := []string{}
	if h.AcceptLanguage == "" {
		reasons = append(reasons, "no_accept_language")
	}
	if strings.Contains(ua, "  ") || strings.Contains(h.Accept, "  ") {
		reasons = append(reasons, "header_whitespace")
	}
	chrome := chromeRe.FindStringSubmatch(ua)
	firefox := firefoxRe.FindStringSubmatch(ua)
	safari := safariRe.FindStringSubmatch(ua)
	version := 0.0
	switch {
	case chrome != nil:
		version = number(chrome[1])
	case firefox != nil:
		version = number(firefox[1])
	case safari != nil:
		version = number(safari[1])
	}
	modern := (chrome != nil && version >= 90) || (firefox != nil && version >= 90) || (safari != nil && version >= 17)
	secure := h.Secure == nil || *h.Secure
	if secure && modern && h.SecFetchMode == "" {
		reasons = append(reasons, "no_fetch_metadata")
	}
	if secure && h.SecChUa != "" && chrome != nil && !strings.Contains(ua, "CriOS") {
		if hinted := chromiumHintRe.FindStringSubmatch(h.SecChUa); hinted != nil && hinted[1] != "" && number(hinted[1]) != number(chrome[1]) {
			reasons = append(reasons, "client_hints_version_mismatch")
		}
		if headlessHintRe.MatchString(h.SecChUa) && !headlessAgentRe.MatchString(ua) {
			reasons = append(reasons, "client_hints_headless_mismatch")
		}
	}
	return reasons
}

// presentsAsBrowser: the request presents as a person's browser: a browser's user agent (not a
// tool's; a headless browser runs the page like any other), the fetch metadata every current
// browser sends to a secure origin (Sec-Fetch-Dest), and nothing incoherent (Accept-Language
// present, client hints matching the user agent). A script that adds one browser header doesn't
// pass. Such requests run the page and earn their own verdict: pace and claims keyed by an address
// never apply to them.
func presentsAsBrowser(h browserHeaders) bool {
	if !mozillaRe.MatchString(h.UserAgent) || h.SecFetchDest == "" {
		return false
	}
	if tool := toolOf(h.UserAgent); tool != nil && tool.Family != "headless_browser" {
		return false
	}
	return len(browserIncoherence(h)) == 0
}

// pathTraitsT is what a path says without the path itself (sent in place of it with Collect.Pages
// "hashed" or "off"). Only well-known names ever appear.
type pathTraitsT struct {
	Kind      string `json:"kind"`
	Family    string `json:"family,omitempty"`
	Discovery string `json:"discovery,omitempty"`
	Auto      bool   `json:"auto,omitempty"`
	Map       bool   `json:"map,omitempty"`
	Script    bool   `json:"script,omitempty"`
	Random    bool   `json:"random,omitempty"`
}

var (
	// Scanner targets, matched on the lower-cased path; the JavaScript lookahead (?=$|[/.?#_-]) is
	// the consuming group at the end (leftmost-first, so the captured family is the same).
	sensitivePathRe = regexp.MustCompile(`^/(\.env|\.git|\.svn|\.hg|\.ds_store|\.aws|\.ssh|\.htaccess|\.htpasswd|web\.config|wp-admin|wp-login\.php|xmlrpc\.php|phpinfo|phpmyadmin|server-status|server-info|actuator|backup|dump\.sql|config\.(?:json|ya?ml|php|js)|swagger|openapi|api-docs|admin|debug|console)(?:$|[/.?#_-])`)
	discoveryFileRe = regexp.MustCompile(`^/(?:robots\.txt|sitemap[\w-]*\.xml(?:\.gz)?|\.well-known/security\.txt|security\.txt|humans\.txt|crossdomain\.xml|asset-manifest\.json|_next/static/[^/]+/_buildmanifest\.js)$`)
	browserAutoRe   = regexp.MustCompile(`^/(?:favicon\.ico|apple-touch-icon[\w.-]*\.png|browserconfig\.xml|site\.webmanifest|manifest\.json|\.well-known/appspecific/)`)
	pageExtRe       = regexp.MustCompile(`\.(?:html?|php|aspx?|jsp)$`)
	fileExtRe       = regexp.MustCompile(`\.[a-z0-9]{1,6}$`)
	scriptExtRe     = regexp.MustCompile(`\.(?:m?js|cjs)$`)
	randomHexRe     = regexp.MustCompile(`[0-9a-f]{32,}`)
)

// requestKind: page, API call, React Server Components payload or file.
func requestKind(url string, rsc bool) string {
	path := pathOf(url)
	if rsc || strings.Contains(url, "_rsc=") {
		return "rsc"
	}
	if strings.HasPrefix(path, "/api/") {
		return "api"
	}
	lower := asciiLower(path)
	if pageExtRe.MatchString(lower) {
		return "document"
	}
	if fileExtRe.MatchString(lower) || strings.HasPrefix(path, "/_next/") {
		return "static"
	}
	return "document"
}

func pathTraits(url string, rsc bool) pathTraitsT {
	path := pathOf(url)
	lower := asciiLower(path)
	t := pathTraitsT{Kind: requestKind(url, rsc)}
	if m := sensitivePathRe.FindStringSubmatch(lower); m != nil {
		fam := strings.ToLower(m[1])
		if !strings.HasPrefix(fam, ".") {
			if i := strings.IndexByte(fam, '.'); i >= 0 {
				fam = fam[:i]
			}
		}
		t.Family = fam
	}
	if discoveryFileRe.MatchString(lower) {
		t.Discovery = strings.ToLower(path)
	}
	if browserAutoRe.MatchString(lower) {
		t.Auto = true
	}
	if strings.HasSuffix(lower, ".map") {
		t.Map = true
	}
	if scriptExtRe.MatchString(lower) {
		t.Script = true
	}
	if randomHexRe.MatchString(lower) {
		t.Random = true
	}
	return t
}

type watchInput struct {
	browserHeaders
	Path   string
	Status int
	Traits *pathTraitsT
}

// watchworthy: should cookieless traffic like this be watched as a visitor investigation?
func watchworthy(w watchInput) bool {
	if tool := toolOf(w.UserAgent); tool != nil && tool.Family != "headless_browser" {
		return !benignFamilies[tool.Family]
	}
	if len(browserIncoherence(w.browserHeaders)) > 0 {
		return true
	}
	var t pathTraitsT
	if w.Traits != nil {
		t = *w.Traits
	} else {
		t = pathTraits(w.Path, false)
	}
	if t.Family != "" || t.Discovery != "" || t.Map {
		return true
	}
	if t.Auto {
		return false
	}
	return w.Status == 404 || w.Status == 405 || w.Status == 410
}
