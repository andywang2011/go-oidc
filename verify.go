package oidc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// idTokenLeeway is the clock-skew window for exp/nbf/iat validation.
const idTokenLeeway = 60 * time.Second

type idTokenClaims struct {
	jwt.RegisteredClaims
	Email         string        `json:"email"`
	Name          string        `json:"name"`
	Picture       string        `json:"picture"`
	EmailVerified emailVerified `json:"email_verified"`
	Nonce         string        `json:"nonce"`
	Tid           string        `json:"tid"`
	Azp           string        `json:"azp"`
}

// emailVerified accepts a JSON bool or the strings "true" and "false".
// Sign in with Apple has issued email_verified as a string.
type emailVerified bool

func (e *emailVerified) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		*e = false
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return fmt.Errorf("oidc: email_verified: %w", err)
		}
		switch s {
		case "true":
			*e = true
		case "false":
			*e = false
		default:
			return fmt.Errorf("oidc: email_verified string %q", s)
		}
		return nil
	}
	var v bool
	if err := json.Unmarshal(b, &v); err != nil {
		return fmt.Errorf("oidc: email_verified: %w", err)
	}
	*e = emailVerified(v)
	return nil
}

// keyLookup resolves the verification key for a token kid.
type keyLookup func(ctx context.Context, kid string) (crypto.PublicKey, error)

func verifyIDToken(ctx context.Context, lookup keyLookup, clientID, expectedIssuer, raw, nonce string) (*Claims, error) {
	if strings.TrimSpace(nonce) == "" {
		return nil, ErrNonceRequired
	}
	parser := jwt.NewParser(jwt.WithValidMethods([]string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"}))
	unverified, _, err := parser.ParseUnverified(raw, &idTokenClaims{})
	if err != nil {
		return nil, fmt.Errorf("oidc: parse id token: %w", err)
	}
	kid, ok := unverified.Header["kid"].(string)
	if !ok || kid == "" {
		return nil, fmt.Errorf("oidc: id token missing kid header")
	}

	pub, err := lookup(ctx, kid)
	if err != nil {
		return nil, err
	}

	token, err := jwt.ParseWithClaims(raw, &idTokenClaims{}, func(t *jwt.Token) (interface{}, error) {
		return pub, nil
	},
		jwt.WithValidMethods([]string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"}),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(idTokenLeeway),
	)
	if err != nil {
		return nil, fmt.Errorf("oidc: verify id token: %w", err)
	}
	if !token.Valid {
		return nil, fmt.Errorf("oidc: id token invalid")
	}

	claims, ok := token.Claims.(*idTokenClaims)
	if !ok {
		return nil, fmt.Errorf("oidc: unexpected claims type")
	}

	if !tokenIssuerOK(expectedIssuer, claims) {
		return nil, fmt.Errorf("oidc: issuer mismatch")
	}
	if !audienceContains(claims.Audience, clientID) {
		return nil, fmt.Errorf("oidc: audience mismatch")
	}
	// OIDC Core 3.1.3.7: with several audiences azp must be present, and
	// whenever it is present it must be this client.
	if (len(claims.Audience) > 1 || claims.Azp != "") && claims.Azp != clientID {
		return nil, fmt.Errorf("oidc: authorized party mismatch")
	}
	if strings.TrimSpace(claims.Subject) == "" {
		return nil, fmt.Errorf("oidc: id token has no subject")
	}
	if claims.Nonce == "" {
		return nil, fmt.Errorf("oidc: nonce required but not present in token")
	}
	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonce)) != 1 {
		return nil, fmt.Errorf("oidc: nonce mismatch")
	}

	return &Claims{
		Sub:           claims.Subject,
		Email:         claims.Email,
		Name:          claims.Name,
		Picture:       claims.Picture,
		EmailVerified: bool(claims.EmailVerified),
	}, nil
}

func audienceContains(aud jwt.ClaimStrings, clientID string) bool {
	for _, a := range aud {
		if a == clientID {
			return true
		}
	}
	return false
}

func normalizeIssuer(issuer string) string {
	return strings.TrimRight(strings.TrimSpace(issuer), "/")
}

// guidPattern is the shape of an Entra tenant id.
var guidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

const microsoftIssuerPrefix = "https://login.microsoftonline.com/"

// microsoftTenantTemplate is the issuer Entra publishes for the
// common, organizations, and consumers metadata documents.
const microsoftTenantTemplate = "https://login.microsoftonline.com/{tenantid}/v2.0"

func microsoftAlias(issuer string) (string, bool) {
	issuer = normalizeIssuer(issuer)
	if !strings.HasPrefix(issuer, microsoftIssuerPrefix) || !strings.HasSuffix(issuer, "/v2.0") {
		return "", false
	}
	tenant := strings.TrimSuffix(strings.TrimPrefix(issuer, microsoftIssuerPrefix), "/v2.0")
	switch tenant {
	case "common", "organizations", "consumers":
		return tenant, true
	default:
		return "", false
	}
}

func discoveryIssuerOK(configured, discovered string) bool {
	configured = normalizeIssuer(configured)
	discovered = normalizeIssuer(discovered)
	if configured == discovered {
		return true
	}
	if _, ok := microsoftAlias(configured); ok {
		return discovered == microsoftTenantTemplate
	}
	return false
}

func tokenIssuerOK(expected string, claims *idTokenClaims) bool {
	expected = normalizeIssuer(expected)
	got := normalizeIssuer(claims.Issuer)
	_, multi := microsoftAlias(expected)
	if !multi {
		return expected != "" && got == expected
	}
	tid := claims.Tid
	if !guidPattern.MatchString(tid) {
		return false
	}
	return got == microsoftIssuerPrefix+tid+"/v2.0"
}
