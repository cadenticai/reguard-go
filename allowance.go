package reguard

import "container/list"

// allowance is a set of token buckets, one per key: take answers whether this use still fits.
// Memory stays bounded: past maxKeys, the least recently used key is forgotten (it starts full
// again if it returns). Not safe for concurrent use; the middleware holds its lock around it.
type allowance struct {
	capacity    float64
	refillPerMs float64
	maxKeys     int
	order       *list.List // least recently used first
	buckets     map[string]*list.Element
}

type bucket struct {
	key    string
	tokens float64
	at     float64
}

func newAllowance(capacity, refillPerMs float64, maxKeys int) *allowance {
	return &allowance{capacity: capacity, refillPerMs: refillPerMs, maxKeys: maxKeys, order: list.New(), buckets: map[string]*list.Element{}}
}

// take uses one token from key's bucket at now (milliseconds), if one is there.
func (a *allowance) take(key string, now float64) bool {
	b := a.refill(key, now)
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// has reports whether take would succeed at now, without using anything.
func (a *allowance) has(key string, now float64) bool { return a.refill(key, now).tokens >= 1 }

func (a *allowance) refill(key string, now float64) *bucket {
	if e, ok := a.buckets[key]; ok {
		b := e.Value.(*bucket)
		b.tokens += (now - b.at) * a.refillPerMs
		if b.tokens > a.capacity {
			b.tokens = a.capacity
		}
		b.at = now
		a.order.MoveToBack(e)
		return b
	}
	b := &bucket{key: key, tokens: a.capacity, at: now}
	a.buckets[key] = a.order.PushBack(b)
	if len(a.buckets) > a.maxKeys {
		oldest := a.order.Front()
		a.order.Remove(oldest)
		delete(a.buckets, oldest.Value.(*bucket).key)
	}
	return b
}
