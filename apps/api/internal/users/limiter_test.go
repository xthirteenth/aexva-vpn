package users

import (
	"testing"
	"time"
)

func TestLimiterNormalizesEmailAndDoesNotLockOtherIP(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	limiter := NewLimiter(2, 10, time.Minute)
	if !limiter.Allowed(now, "203.0.113.5", "User@Example.com") {
		t.Fatal("first attempt")
	}
	limiter.Fail(now, "203.0.113.5", "User@Example.com")
	limiter.Fail(now, "203.0.113.5", "user@example.com")
	if limiter.Allowed(now, "203.0.113.5", "USER@example.com") {
		t.Fatal("same ip and email should be limited after normalization")
	}
	if !limiter.Allowed(now, "203.0.113.9", "user@example.com") {
		t.Fatal("another ip must still be allowed")
	}
}
