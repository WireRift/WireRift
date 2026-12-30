package ratelimit

import (
	"math"
	"testing"
	"time"
)

func TestNegativeCountsAddNoTokens(t *testing.T) {
	l := New(0, 2)
	if l.AllowN(-5) {
		t.Error("AllowN(-5) = true")
	}
	if d := l.ReserveN(-5); d != 0 {
		t.Errorf("ReserveN(-5) = %v", d)
	}
	if !l.AllowN(2) || l.Allow() {
		t.Error("a negative count changed the number of tokens")
	}
}

func TestReserveWithoutRefillWaitsForever(t *testing.T) {
	for _, rate := range []float64{0, 1e-12} {
		l := New(rate, 1)
		l.Allow()
		if d := l.Reserve(); d != time.Duration(math.MaxInt64) {
			t.Errorf("rate %v: wait %v, want the longest duration", rate, d)
		}
	}
}

// Time that passed before a rate change counts at the old rate.
func TestSetRateSettlesElapsedTime(t *testing.T) {
	l := New(0, 100)
	l.AllowN(100)
	l.lastUpdate = time.Now().Add(-time.Hour)
	l.SetRate(1)
	if l.AllowN(50) {
		t.Error("an hour without refill was credited at the new rate")
	}
}
