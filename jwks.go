package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// minRSAKeyBits is the smallest RSA modulus accepted from a JWKS (NIST SP 800-131A).
const minRSAKeyBits = 2048

type jwksDocument struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func fetchJWKS(ctx context.Context, httpClient HTTPDoer, jwksURI string) (map[string]crypto.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("oidc: jwks request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := resolveHTTPClient(httpClient).Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc: jwks fetch: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("oidc: jwks status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	body, err := readLimited(resp.Body, maxResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("oidc: jwks read: %w", err)
	}
	var doc jwksDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("oidc: jwks decode: %w", err)
	}

	keys := make(map[string]crypto.PublicKey, len(doc.Keys))
	var skipped error
	for _, k := range doc.Keys {
		if k.Kid == "" {
			continue
		}
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		pub, err := jwkToPublicKey(k)
		if err != nil {
			// One key we cannot use (an OKP key, a weak RSA key) must not
			// take down sign-in for the keys we can use.
			skipped = err
			continue
		}
		keys[k.Kid] = pub
	}
	if len(keys) == 0 {
		if skipped != nil {
			return nil, fmt.Errorf("oidc: jwks contains no usable signing keys: %w", skipped)
		}
		return nil, fmt.Errorf("oidc: jwks contains no usable signing keys")
	}
	return keys, nil
}

func jwkToPublicKey(k jwkKey) (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		return rsaPublicKeyFromJWK(k.N, k.E)
	case "EC":
		return ecPublicKeyFromJWK(k.Crv, k.X, k.Y)
	default:
		return nil, fmt.Errorf("oidc: unsupported jwk kty %q", k.Kty)
	}
}

func rsaPublicKeyFromJWK(nB64, eB64 string) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(nB64)
	if err != nil {
		nBytes, err = base64.URLEncoding.DecodeString(nB64)
		if err != nil {
			return nil, fmt.Errorf("oidc: decode rsa n: %w", err)
		}
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eB64)
	if err != nil {
		eBytes, err = base64.URLEncoding.DecodeString(eB64)
		if err != nil {
			return nil, fmt.Errorf("oidc: decode rsa e: %w", err)
		}
	}
	if len(eBytes) == 0 || len(eBytes) > 4 {
		return nil, fmt.Errorf("oidc: invalid rsa exponent")
	}
	var eInt int
	for _, b := range eBytes {
		eInt = eInt<<8 + int(b)
	}
	if eInt < 3 || eInt%2 == 0 || eInt > 1<<31-1 {
		return nil, fmt.Errorf("oidc: invalid rsa exponent")
	}
	n := new(big.Int).SetBytes(nBytes)
	if n.BitLen() < minRSAKeyBits {
		return nil, fmt.Errorf("oidc: rsa key has %d bits, need at least %d", n.BitLen(), minRSAKeyBits)
	}
	return &rsa.PublicKey{N: n, E: eInt}, nil
}

func ecPublicKeyFromJWK(crv, xB64, yB64 string) (*ecdsa.PublicKey, error) {
	var curve elliptic.Curve
	switch crv {
	case "P-256":
		curve = elliptic.P256()
	case "P-384":
		curve = elliptic.P384()
	case "P-521":
		curve = elliptic.P521()
	default:
		return nil, fmt.Errorf("oidc: unsupported ec curve %q", crv)
	}
	x, err := decodeCoordinateBytes(xB64)
	if err != nil {
		return nil, fmt.Errorf("oidc: decode ec x: %w", err)
	}
	y, err := decodeCoordinateBytes(yB64)
	if err != nil {
		return nil, fmt.Errorf("oidc: decode ec y: %w", err)
	}
	byteLen := (curve.Params().BitSize + 7) / 8
	if len(x) > byteLen || len(y) > byteLen {
		return nil, fmt.Errorf("oidc: ec coordinate too large for %s", crv)
	}
	uncompressed := make([]byte, 1+2*byteLen)
	uncompressed[0] = 0x04
	copy(uncompressed[1+byteLen-len(x):1+byteLen], x)
	copy(uncompressed[1+2*byteLen-len(y):], y)
	pub, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
	if err != nil {
		return nil, fmt.Errorf("oidc: parse ec public key: %w", err)
	}
	return pub, nil
}

func decodeCoordinateBytes(b64 string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(b64)
		if err != nil {
			return nil, err
		}
	}
	return raw, nil
}

// jwksFetchTimeout bounds a shared refresh, which is detached from the
// cancellation of the request that happened to start it.
const jwksFetchTimeout = 10 * time.Second

// jwksCache caches JWKS keys with a TTL.
//
// Refreshes are single-flight and run without holding mu. An unknown kid forces
// at most one refresh per minRefresh once a refresh has failed to produce it, so
// forged tokens cannot flood the identity provider. While refreshing fails, keys
// past their TTL stay usable for up to maxStale.
type jwksCache struct {
	ttl        time.Duration
	maxStale   time.Duration // <= 0 disables serving expired keys
	minRefresh time.Duration // <= 0 disables the cooldown
	now        func() time.Time
	onError    func(ctx context.Context, err error, servingStale bool)

	mu        sync.Mutex
	keys      map[string]crypto.PublicKey
	fetchedAt time.Time
	failedAt  time.Time // last failed refresh, zero after a success
	missAt    time.Time // last refresh that did not yield the requested kid
	inflight  *jwksFlight
}

// jwksFlight is one shared refresh; keys and err are set before done is closed.
type jwksFlight struct {
	done chan struct{}
	keys map[string]crypto.PublicKey
	err  error
}

func newJWKSCache(ttl time.Duration, now func() time.Time) *jwksCache {
	if ttl <= 0 {
		ttl = DefaultJWKSCacheTTL
	}
	if now == nil {
		now = time.Now
	}
	return &jwksCache{
		ttl:        ttl,
		maxStale:   DefaultJWKSMaxStale,
		minRefresh: DefaultJWKSMinRefreshInterval,
		now:        now,
		onError:    logJWKSRefreshError,
	}
}

func logJWKSRefreshError(ctx context.Context, err error, servingStale bool) {
	slog.WarnContext(ctx, "oidc: jwks refresh failed", "error", err, "serving_stale", servingStale)
}

func (c *jwksCache) fresh() bool {
	return c.keys != nil && c.now().Sub(c.fetchedAt) < c.ttl
}

// staleUsable reports whether cached keys may still be used after a failed refresh.
func (c *jwksCache) staleUsable() bool {
	return c.keys != nil && c.maxStale > 0 && c.now().Sub(c.fetchedAt)-c.ttl < c.maxStale
}

func (c *jwksCache) coolingDown(since time.Time) bool {
	return c.minRefresh > 0 && !since.IsZero() && c.now().Sub(since) < c.minRefresh
}

// lookup returns the key for kid, refreshing when the cache is expired or does
// not know the kid.
func (c *jwksCache) lookup(ctx context.Context, httpClient HTTPDoer, jwksURI, kid string) (crypto.PublicKey, error) {
	c.mu.Lock()
	key, ok := c.keys[kid]
	fresh := c.fresh()
	switch {
	case fresh && ok:
		c.mu.Unlock()
		return key, nil
	case fresh && c.coolingDown(c.missAt):
		c.mu.Unlock()
		return nil, errKeyNotFound(kid)
	case !fresh && c.staleUsable() && c.coolingDown(c.failedAt):
		// The provider just failed: do not make every login wait for it again.
		c.mu.Unlock()
		if ok {
			return key, nil
		}
		return nil, errKeyNotFound(kid)
	}
	flight := c.refreshLocked(ctx, httpClient, jwksURI)
	c.mu.Unlock()

	select {
	case <-flight.done:
	case <-ctx.Done():
		if key, ok := c.cachedKey(kid); ok {
			return key, nil
		}
		return nil, fmt.Errorf("oidc: jwks fetch: %w", ctx.Err())
	}

	if flight.err != nil {
		if key, ok := c.cachedKey(kid); ok {
			return key, nil
		}
		c.recordMiss()
		return nil, flight.err
	}
	if key, ok := flight.keys[kid]; ok {
		return key, nil
	}
	c.recordMiss()
	return nil, errKeyNotFound(kid)
}

func errKeyNotFound(kid string) error {
	return fmt.Errorf("oidc: jwks key %q not found", kid)
}

// cachedKey returns kid from a cache that is fresh or within the stale window.
func (c *jwksCache) cachedKey(kid string) (crypto.PublicKey, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.fresh() && !c.staleUsable() {
		return nil, false
	}
	key, ok := c.keys[kid]
	return key, ok
}

func (c *jwksCache) recordMiss() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.missAt = c.now()
}

// refreshLocked joins the running refresh or starts one. c.mu must be held.
func (c *jwksCache) refreshLocked(ctx context.Context, httpClient HTTPDoer, jwksURI string) *jwksFlight {
	if c.inflight != nil {
		return c.inflight
	}
	flight := &jwksFlight{done: make(chan struct{})}
	c.inflight = flight

	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), jwksFetchTimeout)
	go func() {
		defer cancel()
		defer close(flight.done)
		flight.keys, flight.err = fetchJWKSRecover(fetchCtx, httpClient, jwksURI)

		c.mu.Lock()
		c.inflight = nil
		if flight.err == nil {
			c.keys, c.fetchedAt, c.failedAt = flight.keys, c.now(), time.Time{}
		} else {
			c.failedAt = c.now()
		}
		servingStale := flight.err != nil && !c.fresh() && c.staleUsable()
		c.mu.Unlock()

		if flight.err != nil && c.onError != nil {
			c.onError(fetchCtx, flight.err, servingStale)
		}
	}()
	return flight
}

// fetchJWKSRecover turns a panic in an injected HTTPDoer into an error, because
// the fetch runs on its own goroutine where the caller cannot recover it.
func fetchJWKSRecover(ctx context.Context, httpClient HTTPDoer, jwksURI string) (keys map[string]crypto.PublicKey, err error) {
	defer func() {
		if r := recover(); r != nil {
			keys, err = nil, fmt.Errorf("oidc: jwks fetch panic: %v", r)
		}
	}()
	return fetchJWKS(ctx, httpClient, jwksURI)
}
