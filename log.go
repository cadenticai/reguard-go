package reguard

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// logger writes Reguard's log lines through an *slog.Logger: changes (failing, then recovered),
// never one line per request. Debug lines (Options.Debug) go out at slog.LevelDebug when the
// logger shows that level, else at slog.LevelInfo, so turning on Debug always shows them.
type logger struct {
	custom    *slog.Logger // nil: slog.Default(), read at each line
	debugging bool
}

func (l *logger) out() *slog.Logger {
	if l.custom != nil {
		return l.custom
	}
	return slog.Default()
}

func (l *logger) say(level slog.Level, msg string) {
	defer func() { _ = recover() }() // a broken handler never breaks the app
	l.out().Log(context.Background(), level, "reguard: "+msg)
}

func (l *logger) warn(msg string)  { l.say(slog.LevelWarn, msg) }
func (l *logger) error(msg string) { l.say(slog.LevelError, msg) }
func (l *logger) info(msg string)  { l.say(slog.LevelInfo, msg) }

func (l *logger) debug(msg string) {
	if !l.debugging {
		return
	}
	level := slog.LevelInfo
	func() {
		defer func() { _ = recover() }()
		if l.out().Enabled(context.Background(), slog.LevelDebug) {
			level = slog.LevelDebug
		}
	}()
	l.say(level, msg)
}

type onceKey struct {
	logger *slog.Logger
	kind   string
}

// Messages logged once per logger in this process: several instances writing to the same logger
// say a thing once, and a custom logger still hears it.
var loggedOnce sync.Map

// once logs msg the first time kind comes up for this logger.
func (l *logger) once(kind string, level slog.Level, msg string) {
	if _, seen := loggedOnce.LoadOrStore(onceKey{l.custom, kind}, true); seen {
		return
	}
	l.say(level, msg)
}

// HealthState is what the server's own summary calls to Reguard last saw.
type HealthState string

// The health states, and "off" (Status.Collector) when summaries are off.
const (
	HealthOK       HealthState = "ok"
	HealthFailing  HealthState = "failing"
	HealthRejected HealthState = "rejected"
	HealthPaused   HealthState = "paused"
	HealthOff      HealthState = "off"
)

const (
	// pauseFor: summaries stay paused this long after Reguard answers 429 (the plan's monthly limit).
	pauseFor = time.Hour
	// rejectedRetry: summaries are tried again this long after Reguard rejects the key.
	rejectedRetry = 5 * time.Minute
)

// health tracks what the server's own authenticated calls to Reguard (request summaries) last
// saw. Only these drive fail-open: nothing a visitor sends can make them fail. While Reguard is
// unreachable, rejects the key or is paused for the plan's limit, Require routes stay open (a
// visitor can't get a fresh verdict then, and denying everyone would turn Reguard's outage into
// yours).
type health struct {
	log *logger
	now func() time.Time

	mu          sync.Mutex
	state       HealthState
	since       time.Time
	lastError   string
	pausedUntil time.Time
	retryAt     time.Time
}

func newHealth(log *logger, now func() time.Time) *health {
	return &health{log: log, now: now, state: HealthOK, since: now()}
}

func (h *health) move(state HealthState, lastError string) {
	if state != h.state {
		h.since = h.now()
	}
	h.state = state
	h.lastError = lastError
}

func (h *health) ok() {
	h.mu.Lock()
	was := h.state
	h.move(HealthOK, "")
	h.mu.Unlock()
	if was != HealthOK {
		h.log.info("reaching Reguard again: summaries and require routes are back to normal")
	}
}

func (h *health) failing(reason string) {
	h.mu.Lock()
	was := h.state
	h.move(HealthFailing, reason)
	h.mu.Unlock()
	if was == HealthOK {
		h.log.warn(fmt.Sprintf("can't reach Reguard (%s): summaries are dropped and require routes stay open until it answers", reason))
	}
}

func (h *health) rejected(status int) {
	h.mu.Lock()
	was := h.state
	h.retryAt = h.now().Add(rejectedRetry)
	h.move(HealthRejected, fmt.Sprintf("HTTP %d", status))
	h.mu.Unlock()
	if was != HealthRejected {
		h.log.error(fmt.Sprintf("Reguard rejected REGUARD_KEY (HTTP %d): it is wrong, or was replaced more than 24 hours ago. Copy the current key from the dashboard (API keys). Verdicts won't verify and require routes stay open until it is fixed.", status))
	}
}

func (h *health) paused() {
	h.mu.Lock()
	was := h.state
	h.pausedUntil = h.now().Add(pauseFor)
	h.move(HealthPaused, "HTTP 429")
	h.mu.Unlock()
	if was != HealthPaused {
		h.log.warn("your plan's monthly requests are used up: summaries are paused for an hour and require routes stay open (browsers stop starting too). Upgrade under Billing.")
	}
}

// canSend: a batch may be sent now (not while paused or waiting after a rejection).
func (h *health) canSend() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	return !now.Before(h.pausedUntil) && !now.Before(h.retryAt)
}

// failOpen: Require routes are not enforced while this is true.
func (h *health) failOpen() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.state != HealthOK
}

func (h *health) snapshot() (HealthState, time.Time, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.state, h.since, h.lastError
}
