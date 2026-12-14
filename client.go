package oidc

import (
	"context"
	"crypto"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

type oidcClient struct {
	cfg        Config
	httpClient HTTPDoer

	mu        sync.Mutex
	discovery *openIDConfiguration
	jwks      *jwksCache
	// inflight is closed when the running discovery request finishes.
	inflight chan struct{}
	// failed requests are remembered until retryAt so an outage is not hammered.
	lastErr error
	backoff time.Duration
	retryAt time.Time
}

const (
	discoveryTimeout    = 10 * time.Second
	discoveryMinBackoff = time.Second
	discoveryMaxBackoff = 30 * time.Second
)

// NewClient creates an OIDC client from Config after validation.
func NewClient(cfg Config) (Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	jwks := newJWKSCache(cfg.JWKSCacheTTL, nil)
	if cfg.JWKSMinRefreshInterval != 0 {
		jwks.minRefresh = cfg.JWKSMinRefreshInterval
	}
	if cfg.JWKSMaxStale != 0 {
		jwks.maxStale = cfg.JWKSMaxStale
	}
	if cfg.OnJWKSRefreshError != nil {
		jwks.onError = cfg.OnJWKSRefreshError
	}
	return &oidcClient{
		cfg:        cfg,
		httpClient: resolveHTTPClient(cfg.HTTPClient),
		jwks:       jwks,
	}, nil
}

// loadDiscovery returns the cached document. Concurrent callers share one
// request, made without holding the lock; each caller still honours its own ctx.
func (c *oidcClient) loadDiscovery(ctx context.Context) (*openIDConfiguration, error) {
	for {
		c.mu.Lock()
		if c.discovery != nil {
			doc := c.discovery
			c.mu.Unlock()
			return doc, nil
		}
		if c.inflight == nil {
			if c.lastErr != nil && time.Now().Before(c.retryAt) {
				err := c.lastErr
				c.mu.Unlock()
				return nil, err
			}
			c.inflight = make(chan struct{})
			// One caller giving up must not fail the request for the others.
			go c.fetch(context.WithoutCancel(ctx), c.inflight)
		}
		wait := c.inflight
		c.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		c.mu.Lock()
		doc, err := c.discovery, c.lastErr
		c.mu.Unlock()
		if doc != nil {
			return doc, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

func (c *oidcClient) fetch(ctx context.Context, done chan struct{}) {
	ctx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()
	doc, err := fetchDiscovery(ctx, c.httpClient, c.cfg.discoveryEndpoint())
	switch {
	case err != nil:
	case c.cfg.Issuer != "" && !discoveryIssuerOK(c.cfg.Issuer, doc.Issuer):
		err = fmt.Errorf("oidc: discovery issuer mismatch")
	case c.cfg.Issuer == "" && normalizeIssuer(doc.Issuer) == "":
		// Without a configured issuer the document is the only source of
		// truth; an empty one would make every token issuer acceptable.
		err = fmt.Errorf("oidc: discovery document has no issuer")
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	defer close(done)
	c.inflight = nil
	if err != nil {
		c.lastErr = err
		c.backoff = min(max(c.backoff*2, discoveryMinBackoff), discoveryMaxBackoff)
		c.retryAt = time.Now().Add(c.backoff)
		return
	}
	c.discovery, c.lastErr, c.backoff = doc, nil, 0
}

func (c *oidcClient) expectedIssuer(doc *openIDConfiguration) string {
	if c.cfg.Issuer != "" {
		return normalizeIssuer(c.cfg.Issuer)
	}
	return normalizeIssuer(doc.Issuer)
}

// AuthURL builds the authorization endpoint URL with PKCE S256 parameters.
func (c *oidcClient) AuthURL(ctx context.Context, state, nonce, codeChallenge string) (string, error) {
	if strings.TrimSpace(state) == "" {
		return "", fmt.Errorf("oidc: state is required")
	}
	if strings.TrimSpace(nonce) == "" {
		return "", fmt.Errorf("oidc: nonce is required")
	}
	if strings.TrimSpace(codeChallenge) == "" {
		return "", fmt.Errorf("oidc: code challenge is required")
	}

	doc, err := c.loadDiscovery(ctx)
	if err != nil {
		return "", err
	}

	q := url.Values{}
	q.Set("client_id", c.cfg.ClientID)
	q.Set("response_type", "code")
	q.Set("scope", strings.Join(c.cfg.resolvedScopes(), " "))
	q.Set("redirect_uri", c.cfg.RedirectURI)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")

	u, err := url.Parse(doc.AuthorizationEndpoint)
	if err != nil {
		return "", fmt.Errorf("oidc: authorization endpoint: %w", err)
	}
	// Keep query parameters the provider put in its own endpoint.
	merged := u.Query()
	for k, v := range q {
		merged[k] = v
	}
	u.RawQuery = merged.Encode()
	return u.String(), nil
}

// Exchange trades the authorization code for ID and access tokens.
func (c *oidcClient) Exchange(ctx context.Context, code, codeVerifier string) (string, string, error) {
	if strings.TrimSpace(code) == "" {
		return "", "", fmt.Errorf("oidc: code is required")
	}
	if strings.TrimSpace(codeVerifier) == "" {
		return "", "", fmt.Errorf("oidc: code verifier is required")
	}
	doc, err := c.loadDiscovery(ctx)
	if err != nil {
		return "", "", err
	}
	return exchangeCode(ctx, c.httpClient, doc.TokenEndpoint, c.cfg, code, codeVerifier)
}

// VerifyIDToken validates the ID token using cached JWKS from discovery. The expected nonce is required.
func (c *oidcClient) VerifyIDToken(ctx context.Context, raw, nonce string) (*Claims, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("oidc: id token is required")
	}
	doc, err := c.loadDiscovery(ctx)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(nonce) == "" {
		return nil, ErrNonceRequired
	}
	lookup := func(ctx context.Context, kid string) (crypto.PublicKey, error) {
		return c.jwks.lookup(ctx, c.httpClient, doc.JWKSURI, kid)
	}
	return verifyIDToken(ctx, lookup, c.cfg.ClientID, c.expectedIssuer(doc), raw, nonce)
}
