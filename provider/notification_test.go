package provider

import (
	"context"
	"errors"
	"testing"

	oidc "github.com/andywang2011/go-oidc"
)

type fakeNotifyVerifier struct {
	fakeAppleVerifier
	claims map[string]any
}

func (f *fakeNotifyVerifier) VerifySignedPayload(_ context.Context, raw string) (map[string]any, error) {
	if raw != "good" {
		return nil, errors.New("bad signature")
	}
	return f.claims, nil
}

var _ oidc.PayloadVerifier = (*fakeNotifyVerifier)(nil)

func TestAppleVerifyNotification(t *testing.T) {
	p, _ := newAppleTestProvider(t, []appleIDVerifier{&fakeNotifyVerifier{claims: map[string]any{"events": `{"type":"account-delete","sub":"001.abc"}`}}})
	v, ok := any(p).(AppleNotificationVerifier)
	if !ok {
		t.Fatal("apple provider cannot verify notifications")
	}
	ev, err := v.VerifyNotification(context.Background(), "good")
	if err != nil || ev.Type != "account-delete" || ev.Sub != "001.abc" {
		t.Fatalf("%+v %v", ev, err)
	}
	if _, err := v.VerifyNotification(context.Background(), "forged"); err == nil {
		t.Fatal("forged payload accepted")
	}
}
