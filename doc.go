// Package reguard is Reguard for Go servers. Reguard spots tools that take your web app apart or
// copy it (REA, AI browser agents, crawlers, scanners, site copiers, source-map downloaders) and
// tells your server, so you can slow them down. Normal visitors see nothing.
//
// Put your site key in the environment as REGUARD_KEY (copy it from https://reguard.site/app/),
// then wrap your handler:
//
//	rg := reguard.New(reguard.Options{})
//	defer rg.Close(context.Background())
//	http.ListenAndServe(":8080", rg.Handler(mux))
//
// The middleware serves /_s/* (the browser script and its reports) from your own domain, adds the
// script tag to your HTML pages, puts each visitor's verified verdict on the request context
// (read it with FromRequest), and sends Reguard short request summaries: keyed hashes and coarse
// shapes, never values. Addresses are sent only as a keyed hash. With no REGUARD_KEY it passes
// everything through, so local development keeps working.
//
// It never panics into your handler and never delays a response: summaries are queued and sent in
// the background.
//
// Full guide, verdicts, blocking and privacy: https://reguard.site/docs/
package reguard
