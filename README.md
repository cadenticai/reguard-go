# reguard (Go)

Reguard for your Go server. Reguard spots tools that take your web app apart or copy it (REA, AI
browser agents, crawlers, scanners, site copiers, source-map downloaders) and tells your server,
so you can slow them down. Normal visitors see nothing.

```bash
go get reguard.site/reguard
```

Put your site key in the server's environment as `REGUARD_KEY` (it looks like
`rgk.your-site.v1.…`; copy it from https://reguard.site/app/). Then wrap your handler:

```go
rg := reguard.New(reguard.Options{})
defer rg.Close(context.Background()) // sends the last summaries

http.ListenAndServe(":8080", rg.Handler(mux))
```

The middleware serves `/_s/*` from your own domain, adds the Reguard script tag to your HTML pages,
puts each visitor's verified verdict on the request, and sends Reguard short request summaries:
hashes and shapes, never values. Addresses are sent only as a keyed hash. With no `REGUARD_KEY` it
does nothing, so local development keeps working.

Any router that is an `http.Handler` works the same way:

```go
// chi
r := chi.NewRouter()
r.Use(rg.Middleware)

// gin
r := gin.Default()
http.ListenAndServe(":8080", rg.Handler(r))

// echo
e := echo.New()
http.ListenAndServe(":8080", rg.Handler(e))
```

(With gorilla/mux, wrap the router too: its `Use` runs only on matched routes.)

Read the verdict in a handler:

```go
v := reguard.FromRequest(r) // gin: c.Request, echo: c.Request()
if v.IsFlagged() {          // nil-safe; v.Flagged([]string{"unauthorized_extraction"}, "alert") narrows it
	// slow down, show less, log it
}
```

Turn blocking on when you trust what you see:

```go
rg := reguard.New(reguard.Options{
	Block: &reguard.Block{
		MinStage: "alert",              // default "candidate"
		Require:  []string{"/api/*"},   // these routes answer live pages only
	},
})
```

Blocked requests get a 429 "slow down" answer; clients faster than a person get a short 429 with
`Retry-After`; source maps answer 404. Reguard's own `/_s/*` paths are never blocked. Leave routes
your integrations call with API keys out of `Require`.

Choose what Reguard receives (the tag carries the same choices to the browser):

```go
reguard.Options{Collect: reguard.Collect{
	Pages:      "masked",              // or "hashed" (keyed hashes only) or "off" (only the kind of request)
	Addresses:  "hashed",              // or "off": nothing about visitors' addresses
	NoBehavior: false,                 // true: no click, key or scroll timings from the browser
	NoRequests: false,                 // true: no request summaries
	Skip:       []string{"/account/*"}, // pages Reguard never runs on or reports
}}
```

Each setting and what it costs in detection: https://reguard.site/docs/data-controls/

The middleware never panics into your handlers and never delays a response: summaries go out in
the background. `Flush`, `Hijack` (WebSockets) and `http.ResponseController` work through it.

Full guide, verdicts, blocking and privacy: https://reguard.site/docs/

Go 1.21 or newer. No dependencies.
