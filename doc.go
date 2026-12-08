// Package reguard is Reguard for Go servers. Reguard spots tools that take your web app apart or
// copy it (REA, AI browser agents, crawlers, scanners, site copiers, source-map downloaders) and
// tells your server, so you can block them. Normal visitors see nothing.
//
// Put your site key in the environment as REGUARD_KEY (copy it from https://reguard.site/app/),
// then wrap your handler, and close Reguard after the server on shutdown:
//
//	rg, err := reguard.New(reguard.Options{})
//	if err != nil {
//		log.Fatal(err) // a *reguard.ConfigError names the option
//	}
//	srv := &http.Server{Addr: ":8080", Handler: rg.Handler(mux)}
//	go srv.ListenAndServe()
//	// ... on SIGTERM:
//	_ = srv.Shutdown(ctx) // stop taking requests, finish the ones in flight
//	_ = rg.Close(ctx)     // then send the last summaries
//
// The middleware serves /_s/* (the browser script and its reports) from your own domain, adds the
// script tag to your HTML pages, puts each visitor's verdict on the request context (FromRequest;
// in a dry run, DecisionFromRequest), and sends Reguard short request summaries: keyed hashes and
// coarse shapes, never values. Addresses are sent only as a keyed hash. With Block it also answers
// flagged visitors, routes that need a live page (Block.Require) and clients faster than a person.
// With no REGUARD_KEY it passes everything through, so local development keeps working.
//
// It never panics into your handler and never delays a response: summaries are queued and sent in
// the background. Package reguardtest makes verdicts for your own tests.
//
// Each verdict names its visitor (Verdict.Visitor). Reguard.Visitor (or a Client) looks a visitor
// up, Reguard.Events reads the event feed, and VerifyWebhook checks a webhook delivery.
//
// Full guide, verdicts, blocking and privacy: https://reguard.site/docs/
//
// Deprecated: Reguard is now Invarity. Use invarity.io/invarity (go get invarity.io/invarity), the same
// middleware under its new name; this module keeps working but gets no new releases.
package reguard
