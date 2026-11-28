package users

import (
	"strings"
	"sync"
	"time"
)

// Limiter counts failures by client IP and by the pair of IP plus normalized email.
// An email alone never becomes a global lock, so requests from one address cannot
// block the same account from another address.
type Limiter struct {
	mu        sync.Mutex
	byIP      map[string][]time.Time
	byIPEmail map[string][]time.Time
	ipLimit   int
	pairLimit int
	window    time.Duration
}

func NewLimiter(pairLimit, ipLimit int, window time.Duration) *Limiter {
	return &Limiter{
		byIP:      map[string][]time.Time{},
		byIPEmail: map[string][]time.Time{},
		ipLimit:   ipLimit,
		pairLimit: pairLimit,
		window:    window,
	}
}

func (l *Limiter) Allowed(now time.Time, ip, email string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := pairKey(ip, email)
	return len(l.prune(l.byIP[ip], now)) < l.ipLimit && len(l.prune(l.byIPEmail[key], now)) < l.pairLimit
}

func (l *Limiter) Fail(now time.Time, ip, email string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := pairKey(ip, email)
	l.byIP[ip] = append(l.prune(l.byIP[ip], now), now)
	l.byIPEmail[key] = append(l.prune(l.byIPEmail[key], now), now)
}

func (l *Limiter) prune(times []time.Time, now time.Time) []time.Time {
	cutoff := now.Add(-l.window)
	kept := make([]time.Time, 0, len(times))
	for _, ts := range times {
		if !ts.After(cutoff) {
			continue
		}
		kept = append(kept, ts)
	}
	return kept
}

func pairKey(ip, email string) string {
	return ip + "\n" + strings.ToLower(strings.TrimSpace(email))
}
