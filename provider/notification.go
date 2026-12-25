package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	oidc "github.com/andywang2011/go-oidc"
)

// Apple notification event types that end the user's grant.
const (
	AppleEventConsentRevoked = "consent-revoked"
	AppleEventAccountDelete  = "account-delete"
)

// AppleEvent is the verified content of a Sign in with Apple notification.
type AppleEvent struct {
	Type string `json:"type"`
	Sub  string `json:"sub"`
}

// AppleNotificationVerifier verifies server-to-server notifications. The Apple
// provider satisfies it.
type AppleNotificationVerifier interface {
	// VerifyNotification checks the signed payload against every configured
	// audience and returns the event.
	VerifyNotification(ctx context.Context, payload string) (*AppleEvent, error)
}

func (p *appleProvider) VerifyNotification(ctx context.Context, payload string) (*AppleEvent, error) {
	verifiers := make([]oidc.PayloadVerifier, 0, len(p.audiences))
	for _, a := range p.audiences {
		if pv, ok := a.verifier.(oidc.PayloadVerifier); ok {
			verifiers = append(verifiers, pv)
		}
	}
	return VerifyAppleNotification(ctx, verifiers, payload)
}

// VerifyAppleNotification verifies payload against each verifier (one per
// audience) and decodes the event.
func VerifyAppleNotification(ctx context.Context, verifiers []oidc.PayloadVerifier, payload string) (*AppleEvent, error) {
	lastErr := errors.New("provider: no apple verifier")
	for _, v := range verifiers {
		claims, err := v.VerifySignedPayload(ctx, payload)
		if err != nil {
			lastErr = err
			continue
		}
		// Apple sends "events" as a JSON string.
		raw, _ := claims["events"].(string)
		ev := &AppleEvent{}
		if err := json.Unmarshal([]byte(raw), ev); err != nil || ev.Type == "" || ev.Sub == "" {
			return nil, fmt.Errorf("provider: apple notification: malformed events claim")
		}
		return ev, nil
	}
	return nil, lastErr
}
