// Command basic is a small site behind Reguard (verify/sdk-go-e2e.ts drives it in a browser).
//
//	REGUARD_KEY=rgk.… go run ./examples/basic
//
// ADDR sets the listen address (default 127.0.0.1:8080; port 0 picks one). The first line on
// stdout is the address it serves.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"reguard.site/reguard"
)

const page = `<!doctype html>
<html><head><title>Shop</title></head>
<body><h1>Shop</h1><a href="/next">Next page</a></body></html>`

func main() {
	rg := reguard.New(reguard.Options{
		// Block only claims validated for restriction, and let /api/items answer live pages only.
		Block: &reguard.Block{MinStage: "enforce", Require: []string{"/api/items"}},
	})

	mux := http.NewServeMux()
	mux.HandleFunc("/api/verdict", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		v := reguard.FromRequest(r)
		if v == nil {
			_, _ = w.Write([]byte("null"))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"sid": v.Sid, "site": v.Site, "outcome": v.Outcome, "claims": len(v.Claims), "flagged": v.IsFlagged()})
	})
	mux.HandleFunc("/api/items", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"id":1},{"id":2}]`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/next" {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprint(w, page) // no Content-Type: net/http types it, and Reguard tags it
	})

	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("http://%s\n", ln.Addr())

	srv := &http.Server{Handler: rg.Handler(mux), ReadHeaderTimeout: 10 * time.Second}
	done := make(chan struct{})
	go func() {
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
		<-stop
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = rg.Close(ctx) // send the last summaries
		close(done)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	<-done
}
