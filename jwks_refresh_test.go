package oidc

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type doerFunc func(*http.Request) (*http.Response, error)

func (f doerFunc) Do(r *http.Request) (*http.Response, error) { return f(r) }

func TestJWKSUnknownKidsDoNotFloodProvider(t *testing.T) {
	env := newJWKSEnv(t, map[string]*rsa.PrivateKey{"k1": genKey(t)})
	now := time.Unix(1000, 0)
	cache := newJWKSCache(time.Hour, func() time.Time { return now })
	ctx := context.Background()
	if _, err := cache.lookup(ctx, env.srv.Client(), env.srv.URL, "k1"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if _, err := cache.lookup(ctx, env.srv.Client(), env.srv.URL, fmt.Sprintf("forged-%d", i)); err == nil {
			t.Fatal("forged kid accepted")
		}
	}
	if got := env.calls.Load(); got != 2 {
		t.Fatalf("fetches = %d, want 2", got)
	}

	// A rotated key is picked up once the cooldown ends.
	env.keys.Store(map[string]*rsa.PrivateKey{"k2": genKey(t)})
	if _, err := cache.lookup(ctx, env.srv.Client(), env.srv.URL, "k2"); err == nil {
		t.Fatal("expected rejection during cooldown")
	}
	now = now.Add(DefaultJWKSMinRefreshInterval)
	if _, err := cache.lookup(ctx, env.srv.Client(), env.srv.URL, "k2"); err != nil {
		t.Fatal(err)
	}
}

func TestJWKSServesStaleKeysWithinLimit(t *testing.T) {
	env := newJWKSEnv(t, map[string]*rsa.PrivateKey{"k1": genKey(t)})
	now := time.Unix(1000, 0)
	cache := newJWKSCache(time.Minute, func() time.Time { return now })
	var alerts, staleAlerts, calls atomic.Int32
	reported := make(chan struct{}, 8)
	cache.onError = func(_ context.Context, _ error, stale bool) {
		alerts.Add(1)
		if stale {
			staleAlerts.Add(1)
		}
		reported <- struct{}{}
	}
	ctx := context.Background()
	if _, err := cache.lookup(ctx, env.srv.Client(), env.srv.URL, "k1"); err != nil {
		t.Fatal(err)
	}
	down := doerFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, errors.New("idp down")
	})

	now = now.Add(2 * time.Minute)
	for i := 0; i < 5; i++ {
		if _, err := cache.lookup(ctx, down, env.srv.URL, "k1"); err != nil {
			t.Fatalf("stale key: %v", err)
		}
	}
	<-reported
	if calls.Load() != 1 || alerts.Load() != 1 || staleAlerts.Load() != 1 {
		t.Fatalf("calls=%d alerts=%d stale=%d, want 1 each", calls.Load(), alerts.Load(), staleAlerts.Load())
	}

	now = now.Add(DefaultJWKSMaxStale)
	if _, err := cache.lookup(ctx, down, env.srv.URL, "k1"); err == nil {
		t.Fatal("key older than the stale limit accepted")
	}

	// A negative limit rejects expired keys at once.
	cache.maxStale = -1
	cache.fetchedAt = now.Add(-2 * time.Minute)
	if _, err := cache.lookup(ctx, down, env.srv.URL, "k1"); err == nil {
		t.Fatal("expired key accepted with stale serving disabled")
	}
}

func TestJWKSSingleFlightWithoutLockDuringFetch(t *testing.T) {
	env := newJWKSEnv(t, map[string]*rsa.PrivateKey{"k1": genKey(t)})
	cache := newJWKSCache(time.Hour, nil)
	ctx := context.Background()
	if _, err := cache.lookup(ctx, env.srv.Client(), env.srv.URL, "k1"); err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	slow := doerFunc(func(r *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		return env.srv.Client().Do(r)
	})

	var wg sync.WaitGroup
	lookupUnknown := func() {
		defer wg.Done()
		if _, err := cache.lookup(ctx, slow, env.srv.URL, "forged"); err == nil {
			t.Error("forged kid accepted")
		}
	}
	wg.Add(1)
	go lookupUnknown()
	<-started
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go lookupUnknown()
	}

	// A known kid is served while the fetch is still blocked.
	if _, err := cache.lookup(ctx, slow, env.srv.URL, "k1"); err != nil {
		t.Fatal(err)
	}
	// A cancelled waiter returns without waiting for the fetch.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := cache.lookup(cancelled, slow, env.srv.URL, "other"); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	close(release)
	wg.Wait()
	if got := calls.Load(); got != 1 {
		t.Fatalf("fetches = %d, want 1", got)
	}
}

func TestJWKSFetchSurvivesCallerCancelAndPanic(t *testing.T) {
	env := newJWKSEnv(t, map[string]*rsa.PrivateKey{"k1": genKey(t)})
	cache := newJWKSCache(time.Hour, nil)
	cache.onError = nil

	boom := doerFunc(func(*http.Request) (*http.Response, error) { panic("boom") })
	if _, err := cache.lookup(context.Background(), boom, env.srv.URL, "k1"); err == nil {
		t.Fatal("expected error from panicking doer")
	}

	release := make(chan struct{})
	slow := doerFunc(func(r *http.Request) (*http.Response, error) {
		<-release
		if err := r.Context().Err(); err != nil {
			return nil, err
		}
		return env.srv.Client().Transport.RoundTrip(r)
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := cache.lookup(ctx, slow, env.srv.URL, "k1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	close(release)
	if _, err := cache.lookup(context.Background(), slow, env.srv.URL, "k1"); err != nil {
		t.Fatalf("shared fetch was cancelled with its first caller: %v", err)
	}
}
