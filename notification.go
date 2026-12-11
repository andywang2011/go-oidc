package oidc

import (
	"context"
	"crypto"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// payloadMaxAge bounds how old a signed server notification may be.
const payloadMaxAge = 24 * time.Hour

// PayloadVerifier verifies a JWT the issuer sends to the application on its own,
// such as a Sign in with Apple server-to-server notification. Clients built by
// this package implement it.
type PayloadVerifier interface {
	// VerifySignedPayload checks signature, issuer, audience and age and returns
	// the claims. The token must carry an "events" claim, so an ID token cannot
	// be replayed as a notification.
	VerifySignedPayload(ctx context.Context, raw string) (map[string]any, error)
}

func (c *oidcClient) VerifySignedPayload(ctx context.Context, raw string) (map[string]any, error) {
	doc, err := c.loadDiscovery(ctx)
	if err != nil {
		return nil, err
	}
	claims := jwt.MapClaims{}
	_, err = jwt.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, fmt.Errorf("missing kid header")
		}
		var key crypto.PublicKey
		key, err := c.jwks.lookup(ctx, c.httpClient, doc.JWKSURI, kid)
		return key, err
	},
		jwt.WithValidMethods([]string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"}),
		jwt.WithIssuer(c.expectedIssuer(doc)),
		jwt.WithAudience(c.cfg.ClientID),
		jwt.WithLeeway(idTokenLeeway),
	)
	if err != nil {
		return nil, fmt.Errorf("oidc: verify payload: %w", err)
	}
	issued, err := claims.GetIssuedAt()
	if err != nil || issued == nil || time.Since(issued.Time) > payloadMaxAge {
		return nil, fmt.Errorf("oidc: verify payload: missing or old iat")
	}
	if _, ok := claims["events"]; !ok {
		return nil, fmt.Errorf("oidc: verify payload: no events claim")
	}
	return claims, nil
}
