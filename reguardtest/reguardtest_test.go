package reguardtest_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"reguard.site/reguard"
	"reguard.site/reguard/reguardtest"
)

// The same cookie from the same key, session, claims and time as the Node and Python helpers
// (vectors.json, testCookie).
func TestCookieMatchesTheVectors(t *testing.T) {
	raw, err := os.ReadFile("../testdata/vectors.json")
	if errors.Is(err, fs.ErrNotExist) {
		raw, err = os.ReadFile("../../conformance/vectors.json")
	}
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Key        string `json:"key"`
		TestCookie []struct {
			Sid      string          `json:"sid"`
			Claims   []reguard.Claim `json:"claims"`
			IssuedAt int64           `json:"issuedAt"`
			Out      string          `json:"out"`
		} `json:"testCookie"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.TestCookie) == 0 {
		t.Fatal("no testCookie vectors")
	}
	for _, c := range v.TestCookie {
		opts := []reguardtest.Option{reguardtest.IssuedAt(time.UnixMilli(c.IssuedAt))}
		if c.Sid != reguardtest.DefaultSID {
			opts = append(opts, reguardtest.WithSID(c.Sid))
		}
		if len(c.Claims) > 0 {
			opts = append(opts, reguardtest.WithClaims(c.Claims...))
		}
		got, err := reguardtest.Cookie(v.Key, opts...)
		if err != nil || got != c.Out {
			t.Errorf("%s:\n got %s (%v)\nwant %s", c.Sid, got, err, c.Out)
		}
	}
	// The vectors' first claim is what Claim makes.
	if c := reguardtest.Claim(reguard.LabelUnauthorizedExtraction, ""); c != v.TestCookie[1].Claims[0] {
		t.Errorf("Claim: %+v, want %+v", c, v.TestCookie[1].Claims[0])
	}
}

func TestHelpers(t *testing.T) {
	key := reguardtest.Key("shop")
	if !regexp.MustCompile(`^rgk\.shop\.v1\.[\w-]{32}$`).MatchString(key) || key == reguardtest.Key("shop") {
		t.Errorf("Key: %s", key)
	}
	if !strings.HasPrefix(reguardtest.Key(""), "rgk.test-site.v1.") {
		t.Error(`Key("") is for "test-site"`)
	}
	if c := reguardtest.Claim(reguard.LabelREA, reguard.StageCandidate); c != (reguard.Claim{Rule: "test.claim.rea", Label: reguard.LabelREA, Stage: reguard.StageCandidate}) {
		t.Errorf("Claim: %+v", c)
	}
	for _, bad := range []string{"", "bare_secret", "rgk.site.v1"} {
		if _, err := reguardtest.Cookie(bad); err == nil {
			t.Errorf("Cookie(%q) should fail", bad)
		}
	}
	cookie, err := reguardtest.Cookie(key)
	if err != nil || !strings.HasPrefix(cookie, "_s="+reguardtest.DefaultSID+"; _sv=v1.") {
		t.Errorf("Cookie: %s %v", cookie, err)
	}
}

// Your tests drive your app with a made-up verdict; the middleware verifies it like a real one.
func TestWithTheMiddleware(t *testing.T) {
	key := reguardtest.Key("shop")
	rg, err := reguard.New(reguard.Options{Key: key, Block: &reguard.Block{}, Collect: reguard.Collect{NoRequests: true}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rg.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v := reguard.FromRequest(r); v != nil {
			_, _ = fmt.Fprintf(w, "%s %s %v", v.Sid, v.Source, v.IsFlagged())
		}
	})))
	defer srv.Close()
	get := func(cookie string) (int, string) {
		req, _ := http.NewRequest("GET", srv.URL+"/api/items", nil)
		req.Header.Set("Cookie", cookie)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(body)
	}
	clean, _ := reguardtest.Cookie(key, reguardtest.WithSID("clean_session_1"))
	if status, body := get(clean); status != 200 || body != "clean_session_1 browser false" {
		t.Errorf("clean: %d %q", status, body)
	}
	flagged, _ := reguardtest.Cookie(key, reguardtest.WithClaims(reguardtest.Claim(reguard.LabelUnauthorizedExtraction, reguard.StageAlert)))
	if status, body := get(flagged); status != 429 || !strings.Contains(body, `"code":"reguard.blocked"`) {
		t.Errorf("flagged: %d %q", status, body)
	}
	expired, _ := reguardtest.Cookie(key, reguardtest.WithSID("old_session_1"), reguardtest.IssuedAt(time.Now().Add(-11*time.Minute)))
	if status, body := get(expired); status != 200 || strings.Contains(body, "old_session_1") {
		t.Errorf("expired: %d %q", status, body)
	}
	other, _ := reguardtest.Cookie(reguardtest.Key("shop"), reguardtest.WithClaims(reguardtest.Claim(reguard.LabelREA, "")))
	if status, _ := get(other); status != 200 {
		t.Errorf("signed with another key: %d", status)
	}
}

func ExampleCookie() {
	key := reguardtest.Key("shop") // pass it as reguard.Options{Key: key}
	cookie, err := reguardtest.Cookie(key,
		reguardtest.WithClaims(reguardtest.Claim(reguard.LabelUnauthorizedExtraction, reguard.StageAlert)))
	if err != nil {
		panic(err)
	}
	req := httptest.NewRequest("GET", "/api/items", nil)
	req.Header.Set("Cookie", cookie)
	fmt.Println(strings.HasPrefix(cookie, "_s="+reguardtest.DefaultSID+"; _sv=v1."))
	// Output: true
}
