package client

import (
	"context"
	"math/rand/v2"
	"time"
)

const jitterShare = 10

// Backoff doubles the wait after each failed attempt, from Base up to Cap, for at most Attempts attempts.
type Backoff struct {
	Base     time.Duration
	Cap      time.Duration
	Attempts int
}

func DefaultBackoff() Backoff {
	return Backoff{Base: 10 * time.Second, Cap: 5 * time.Minute, Attempts: 8}
}

func (b Backoff) Delay(attempt int) time.Duration {
	delay := b.Base
	for range attempt {
		if delay >= b.Cap {
			break
		}
		delay *= 2
	}
	return min(delay, b.Cap)
}

// Jitter shortens a wait by up to a tenth, so hosts started together do not call in together.
func Jitter(wait time.Duration) time.Duration {
	spread := int64(wait / jitterShare)
	if spread <= 0 {
		return wait
	}
	return wait - time.Duration(rand.Int64N(spread+1))
}

func Sleep(ctx context.Context, wait time.Duration) error {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
